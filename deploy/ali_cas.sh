#!/usr/bin/env sh

# Standalone CAS upload and optional OSS CNAME certificate update for acme.sh.
# Unset restores saved targets on renewal. An explicit empty value disables OSS.
# export ALIYUN_OSS_BINDINGS="bucket@oss-cn-hangzhou.aliyuncs.com:static.example.com"
# Default: read Ali_Key and Ali_Secret from the environment or account.conf.
# Optional per-domain override: Ali_CAS_Key and Ali_CAS_Secret.
# Set both overrides to empty to restore shared credentials after success.
# Optional: Ali_CAS_AcmeInstanceId=prod-east-01. Defaults to a persistent random ID.
# Expired plugin uploads are cleaned up after successful deployments.

# acme.sh passes domain, key, leaf certificate, CA file and full chain.
ali_cas_deploy() (
  set +x
  set -f
  LC_ALL=C
  export LC_ALL
  _cdomain="$1"
  _ckey="$2"
  _cfullchain="$5"

  _ali_cas_prepare || return 1
  _ali_cas_instance_id || return 1
  if [ -n "$_targets" ]; then
    _ali_cas_oss_preflight || return 1
  fi
  _ali_cas_ensure_certificate || return 1
  _info "CAS CertId=$_cid"
  if [ -n "$_targets" ]; then
    _ali_cas_oss_bind || return 1
  fi
  _ali_cas_finish || return 1
  _ali_cas_cleanup || _info "Warning: CAS cleanup incomplete. Deployment succeeded."
  return 0
)

# Select a complete pair from one source. Never update dns_ali's account settings.
_ali_cas_credentials() {
  _credential_action=keep
  if [ "${Ali_CAS_Key+x}${Ali_CAS_Secret+x}" = xx ] &&
    [ -z "$Ali_CAS_Key" ] && [ -z "$Ali_CAS_Secret" ]; then
    _credential_action=clear
  elif [ -n "${Ali_CAS_Key+x}${Ali_CAS_Secret+x}" ]; then
    _credential_action=save
  else
    _getdeployconf Ali_CAS_Key
    _getdeployconf Ali_CAS_Secret
  fi

  if [ "$_credential_action" = save ] || [ -n "$Ali_CAS_Key$Ali_CAS_Secret" ]; then
    _cas_key=$Ali_CAS_Key
    _cas_secret=$Ali_CAS_Secret
    _pair="Ali_CAS_Key and Ali_CAS_Secret"
  elif [ -n "$Ali_Key$Ali_Secret" ]; then
    _cas_key=$Ali_Key
    _cas_secret=$Ali_Secret
    _pair="Ali_Key and Ali_Secret"
  else
    _cas_key=$(_readaccountconf_mutable Ali_Key)
    _cas_secret=$(_readaccountconf_mutable Ali_Secret)
    _pair="Ali_Key and Ali_Secret"
  fi
  if [ -z "$_cas_key" ] || [ -z "$_cas_secret" ]; then
    _err "Provide both $_pair"
    return 1
  fi
  return 0
}

# One stable identity per acme.sh account.conf, shared by its certificate hooks.
_ali_cas_instance_id() {
  _saved_id=$(_readaccountconf_mutable Ali_CAS_AcmeInstanceId) || return 1
  # Upgrade an existing account without changing the identity used for CAS.
  _legacy_id=$(_readaccountconf_mutable Ali_CAS_Instance) || return 1
  Ali_CAS_AcmeInstanceId=${Ali_CAS_AcmeInstanceId:-${_saved_id:-$_legacy_id}}
  if [ -z "$Ali_CAS_AcmeInstanceId" ]; then
    Ali_CAS_AcmeInstanceId=$("${ACME_OPENSSL_BIN:-openssl}" rand -hex 16) || return 1
  fi
  case "$Ali_CAS_AcmeInstanceId" in
    ''|[!a-zA-Z0-9]*|*[!a-zA-Z0-9_.-]*)
      _err "Invalid Ali_CAS_AcmeInstanceId. Use letters, digits, dots, underscores or hyphens, starting with a letter or digit."
      return 1 ;;
  esac
  if [ "${#Ali_CAS_AcmeInstanceId}" -gt 64 ]; then
    _err "Ali_CAS_AcmeInstanceId exceeds 64 characters"
    return 1
  fi
  if [ "$Ali_CAS_AcmeInstanceId" != "$_saved_id" ]; then
    _saveaccountconf_mutable Ali_CAS_AcmeInstanceId "$Ali_CAS_AcmeInstanceId" || return 1
    [ "$(_readaccountconf_mutable Ali_CAS_AcmeInstanceId)" = "$Ali_CAS_AcmeInstanceId" ] ||
      { _err "Cannot persist Ali_CAS_AcmeInstanceId"; return 1; }
  fi
  if [ -n "$_legacy_id" ]; then
    _clearaccountconf_mutable Ali_CAS_Instance || return 1
  fi
  return 0
}

_ali_cas_prepare() {
  _getdeployconf Ali_CAS_REGION

  Ali_CAS_REGION=${Ali_CAS_REGION:-cn-hangzhou}
  _ali_cas_credentials || return 1
  if [ -z "${ALIYUN_OSS_BINDINGS+x}" ]; then
    _getdeployconf ALIYUN_OSS_BINDINGS
  fi
  _targets=$(printf "%s" "$ALIYUN_OSS_BINDINGS" | tr "[:space:]" " " | sed "s/^ *//;s/ *$//;s/  */ /g")
  if ! _exists curl; then
    _err "Missing curl"
    return 1
  fi
  if [ "$Ali_CAS_REGION" != cn-hangzhou ]; then
    _err "Expected Ali_CAS_REGION=cn-hangzhou"
    return 1
  fi
  _pub=$("${ACME_OPENSSL_BIN:-openssl}" pkey -in "$_ckey" -passin pass: -pubout) || return 1
  _leaf=$("${ACME_OPENSSL_BIN:-openssl}" x509 -in "$_cfullchain" -pubkey -noout) || return 1
  [ "$_pub" = "$_leaf" ] || { _err "Private key mismatch"; return 1; }
  return 0
}

# Match the leaf and management tags. The chain is only needed for uploads.
_ali_cas_ensure_certificate() {
  _owner=$(printf '%s' "$_cas_key/$Ali_CAS_REGION/$_cdomain/$Ali_CAS_AcmeInstanceId" | _ali_cas_sha) || return 1
  _fingerprint=$("${ACME_OPENSSL_BIN:-openssl}" x509 -in "$_cfullchain" -noout -fingerprint -sha1 |
    cut -d= -f2 | tr -d ':' | grep -E '^[A-F0-9]{40}$') || return 1
  _name=$(printf '%s' "$_cdomain" | sed 's/\*/wildcard/g;s/[^a-zA-Z0-9]/_/g')
  _valid=$(_ali_cas_candidates active) || { _err "Cannot query active CAS uploads"; return 1; }
  for _pair in $_valid; do
    _instance=${_pair#*:}
    _match=$(_ali_cas_tags "$_instance") ||
      { _err "Cannot verify CAS tags"; return 1; }
    if [ "$_match" = 1 ]; then
      _cid=${_pair%%:*}
      _info "Reusing CAS certificate $_cid"
      return 0
    fi
  done
  _ali_cas_upload
}

_ali_cas_upload() {
  _token=$(printf '%s' "$_owner$_fingerprint" | _ali_cas_sha) || return 1
  _cert=$(_ali_cas_encode <"$_cfullchain") || return 1
  _key=$(_ali_cas_encode <"$_ckey") || return 1
  [ -n "$_cert" ] && [ -n "$_key" ] || return 1
  _body="Name=$(printf '%.33s-%.8s-%.12s' "$_name" "$Ali_CAS_AcmeInstanceId" "$_token")&ClientToken=$(printf '%.32s' "$_token")"
  _body="$_body&Tags.1.Key=ManagedBy&Tags.1.Value=acme.sh&Tags.2.Key=AcmeHook&Tags.2.Value=ali_cas"
  _body="$_body&Tags.3.Key=AcmeInstanceId&Tags.3.Value=$Ali_CAS_AcmeInstanceId"
  _body="$_body&Cert=$_cert&Key=$_key"
  unset _key _cert
  _result=$(_ali_cas_rpc UploadUserCertificate "$_body") || return 1
  unset _body
  _cid=$(printf '%s\n' "$_result" | _egrep_o '"(CertId|CertificateId)"[[:space:]]*:[[:space:]]*("[0-9]+"|[0-9]+)[[:space:]]*[,}]' |
    cut -d : -f 2 | tr -d ' ",}\t')
  case "$_cid" in
    ''|*[!0-9]*) _err "Missing or invalid CAS CertId"; return 1 ;;
  esac
}

_ali_cas_tags() (
  _query="RegionId=$Ali_CAS_REGION&ResourceType=instance&ResourceId.1=$1&MaxResults=20"
  _json=$(_ali_cas_rpc ListTagResources "$_query") || exit 1
  printf '%s\n' "$_json" | _ali_cas_page 0 "$1"
)

# Read every CNAME before uploading. Each plan entry ends in /previous-id.
_ali_cas_oss_preflight() {
  _plan=
  for _item in $_targets; do
    _ali_cas_oss_parse "$_item" || return 1
    _info "Checking OSS $_domain"
    _xml=$(_ali_cas_oss_cname_request GET '') || return 1
    _prev=$(printf '%s' "$_xml" | _ali_cas_oss_previous "$_domain") ||
      { _err "Missing OSS CNAME or invalid response for $_domain"; return 1; }
    _plan="$_plan $_item/$_prev"
  done
  if [ -z "$_plan" ]; then
    _err "Empty OSS bindings"
    return 1
  fi
  return 0
}

# Stop on the first failed write. Earlier targets may already use the new ID.
_ali_cas_oss_bind() {
  for _entry in $_plan; do
    _ali_cas_oss_parse "${_entry%/*}" || return 1
    _prev=${_entry##*/}
    _new="$_cid-$Ali_CAS_REGION"
    [ "$_prev" != "$_new" ] || continue
    _guard='<Force>true</Force>'
    if [ -n "$_prev" ]; then
      _guard="<PreviousCertId>$_prev</PreviousCertId>"
    fi
    _xml="<BucketCnameConfiguration><Cname><Domain>$_domain</Domain>"
    _xml="$_xml<CertificateConfiguration><CertId>$_new</CertId>$_guard"
    _xml="$_xml</CertificateConfiguration></Cname></BucketCnameConfiguration>"
    _ali_cas_oss_cname_request POST "$_xml" >/dev/null ||
      { _err "OSS update failed for $_domain. Retaining CAS $_cid"; return 1; }
    _info "Updated OSS $_domain"
  done
  return 0
}

# Parse the two CAS response schemas. Tokenize quoted values as a whole so
# text in a certificate name cannot supply fields or join adjacent records.
_ali_cas_page() {
  awk -v owner="$Ali_CAS_AcmeInstanceId" -v domain="$_cdomain" -v page="$1" -v resource="${2:-}" \
    -v mode="${3:-expired}" -v leaf="$_fingerprint" '
    function token(   t) {
      sub(/^[[:space:]]+/, "", s)
      if (!match(s, /^("([^"\\]|\\.)*"|[0-9]+|true|false|null|[][{}:,])/)) exit 1
      t=substr(s,1,RLENGTH); s=substr(s,RLENGTH+1)
      return t
    }
    function expect(t) { if (token()!=t) exit 1 }
    function value(   v) {
      v=token()
      if (v ~ /^[][{}:,]$/) exit 1
      return v
    }
    function record(   k,v,sep,id,cn,expired,upload,instance,fp,status) {
      ++count
      do {
        k=token(); expect(":"); v=value()
        if (k !~ /^"/ || seen[count,k]++) exit 1
        if (k=="\"CertificateId\"") id=v
        if (k=="\"InstanceId\"") instance=v
        if (k=="\"CommonName\"") cn=v
        if (k=="\"Expired\"") expired=v
        if (k=="\"Upload\"") upload=v
        if (k=="\"Fingerprint\"") fp=toupper(v)
        if (k=="\"Status\"") status=v
        sep=token()
      } while (sep==",")
      if (sep!="}" || id !~ /^[1-9][0-9]*$/ || ids[id]++) exit 1
      if (cn!="\"" domain "\"" || upload!="true") return
      if (mode=="active") {
        if (expired!="false" || fp!="\"" leaf "\"" ||
            (status!="\"ISSUED\"" && status!="\"WILLEXPIRED\"")) return
      } else if (expired!="true") return
      if (instance !~ /^"cas-upload-[a-zA-Z0-9_-]+"$/) exit 1
      matches=matches " " id ":" substr(instance,2,length(instance)-2)
    }
    function tags(   sep,k,v,rid,tagkey,tagval,kind,n,managed,hook,ours) {
      expect("{"); expect("\"TagResource\""); expect(":"); expect("[")
      sep=token()
      while (sep=="{") {
        ++n
        rid=tagkey=tagval=kind=""
        do {
          k=token(); expect(":"); v=value()
          if (k !~ /^"/ || seen[n,k]++) exit 1
          if (k=="\"ResourceId\"") rid=v
          if (k=="\"ResourceType\"") kind=v
          if (k=="\"TagKey\"") tagkey=v
          if (k=="\"TagValue\"") tagval=v
          sep=token()
        } while (sep==",")
        if (sep!="}" || rid!="\"" resource "\"" || tolower(kind)!="\"instance\"" || keys[tagkey]++) exit 1
        if (tagkey=="\"ManagedBy\"" && tagval=="\"acme.sh\"") managed=1
        if (tagkey=="\"AcmeHook\"" && tagval=="\"ali_cas\"") hook=1
        if (owner!="" && tagkey=="\"AcmeInstanceId\"" && tagval=="\"" owner "\"") ours=1
        sep=token()
        if (sep=="]") break
        if (sep!=",") exit 1
        sep=token()
        if (sep!="{") exit 1
      }
      if (sep!="]") exit 1
      expect("}")
      tagged=(managed && hook && ours)
      taglist=1
    }
    BEGIN {
      if ((getline s)!=1) exit 1
      expect("{")
      do {
        key=token(); expect(":")
        if (key !~ /^"/ || fields[key]++) exit 1
        if (resource!="" && key=="\"TagResources\"") {
          tags()
        } else if (resource=="" && key=="\"CertificateOrderList\"") {
          expect("["); sep=token()
          if (sep!="]") {
            while (1) {
              if (sep!="{") exit 1
              record(); sep=token()
              if (sep=="]") break
              if (sep!=",") exit 1
              sep=token()
            }
          }
          list=1
        } else meta[key]=value()
        sep=token()
      } while (sep==",")
      if (resource!="") {
        nextpage=meta["\"NextToken\""]
        if (sep!="}" || s !~ /^[[:space:]]*$/ || !taglist ||
            (nextpage!="" && nextpage!="\"\"" && nextpage!="null")) exit 1
        print tagged+0
        exit 0
      }
      total=meta["\"TotalCount\""]; size=meta["\"ShowSize\""]
      if (sep!="}" || s !~ /^[[:space:]]*$/ || !list ||
          total !~ /^(0|[1-9][0-9]*)$/ || size!="50" ||
          meta["\"CurrentPage\""]!=page) exit 1
      left=total-(page-1)*size
      if (count+0!=(left<50 ? left : 50)) exit 1
      print total matches
    }'
}

# Finish reading all pages before deleting anything. Never delete on a
# partial query, changed page count or unexpected response.
_ali_cas_candidates() (
  _mode=$1
  case "$_mode" in
    active) _filter= ;;
    expired) _filter='Status=EXPIRED&' ;;
    *) exit 1 ;;
  esac
  _keyword=$(printf '%s' "$_cdomain" | _url_encode upper-hex) || exit 1
  [ -n "$_keyword" ] || exit 1
  _page=1
  _total=
  while :; do
    _query="OrderType=UPLOAD&${_filter}Keyword=$_keyword&CurrentPage=$_page&ShowSize=50"
    _json=$(_ali_cas_rpc ListUserCertificateOrder "$_query") || exit 1
    _row=$(printf '%s\n' "$_json" | _ali_cas_page "$_page" "" "$_mode") || exit 1
    set -- $_row
    [ -n "$1" ] || exit 1
    [ -z "$_total" ] || [ "$_total" = "$1" ] || exit 1
    _total=$1
    shift
    printf '%s ' "$@"
    [ "$((_page * 50))" -lt "$_total" ] || break
    _page=$((_page + 1))
  done
)

# Validate every candidate before deleting any. A partial tag list is unsafe.
_ali_cas_cleanup() (
  _expired=$(_ali_cas_candidates expired) || exit 1
  _delete=
  _seen=
  for _pair in $_expired; do
    _id=${_pair%%:*}
    _instance=${_pair#*:}
    [ "$_id" != "$_cid" ] || continue
    case " $_seen " in *" $_id "*) exit 1 ;; esac
    _seen="$_seen $_id"
    _managed=$(_ali_cas_tags "$_instance") || exit 1
    if [ "$_managed" = 1 ]; then
      _delete="$_delete $_id"
    fi
  done
  if [ -z "$_delete" ]; then
    _info "No expired CAS uploads managed by ali_cas for $_cdomain"
  fi
  for _id in $_delete; do
    if _ali_cas_rpc DeleteUserCertificate "CertId=$_id" >/dev/null; then
      _info "Deleted expired CAS certificate $_id"
    else
      _info "Warning: CAS deletion failed for $_id. Will retry after next successful deployment."
    fi
  done
  exit 0
)

_ali_cas_finish() {
  case "$_credential_action" in
    save)
      _savedeployconf Ali_CAS_Key "$_cas_key" || return 1
      _savedeployconf Ali_CAS_Secret "$_cas_secret" || return 1
      ;;
    clear)
      _cleardeployconf Ali_CAS_Key || return 1
      _cleardeployconf Ali_CAS_Secret || return 1
      ;;
  esac
  _savedeployconf Ali_CAS_REGION "$Ali_CAS_REGION" || return 1
  if [ -n "$_targets" ]; then
    _savedeployconf ALIYUN_OSS_BINDINGS "$_targets" || return 1
  else
    _cleardeployconf ALIYUN_OSS_BINDINGS || return 1
  fi
  return 0
}

# _url_encode logs its hex input at debug level 3. Restrict only this subshell.
_ali_cas_encode() (
  DEBUG=0
  LOG_LEVEL=0
  SYS_LOG=0
  _url_encode upper-hex
)

_ali_cas_sha() {
  _digest sha256 hex | grep -E '^[a-f0-9]{64}$'
}

_ali_cas_hex() {
  _hex_dump | tr -d ' '
}

_ali_cas_mac() {
  _hmac sha256 "$1" hex | grep -E '^[a-f0-9]{64}$'
}

# CAS needs more than the five custom headers supported by _post_file.
# Send private data on stdin, outside curl arguments and debug logs.
_ali_cas_http() (
  _payload=$1
  shift
  _reply=$(printf '%s' "$_payload" | curl -q -sS --connect-timeout 10 --max-time 60 -w '\n%{http_code}' "$@") || exit 1
  _status=${_reply##*'
'}
  _data=${_reply%'
'*}
  case "$_status" in
    2??) printf '%s' "$_data" ;;
    *)
      _code=$(printf '%s\n' "$_data" | _normalizeJson | _egrep_o '"(Code|RequestId)":"[a-zA-Z0-9._-]+"' | cut -d '"' -f 4 | tr '\n' ' ')
      if [ -z "$_code" ]; then
        _code=$(printf '%s' "$_data" | sed -n 's/.*<Code>\([^<]*\)<\/Code>.*/\1/p')
      fi
      _err "Aliyun HTTP $_status $(printf '%s' "$_code" | tr -cd 'A-Za-z0-9._ -' | cut -c1-120)" >&2
      exit 1 ;;
  esac
)

# ACS3 signs the form body hash. Preserve the blank lines in the canonical request.
_ali_cas_rpc() (
  _hash=$(printf '%s' "$2" | _ali_cas_sha) || exit 1
  _stamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  _nonce=$("${ACME_OPENSSL_BIN:-openssl}" rand -hex 16) || exit 1
  _names='content-type;host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version'
  _type=application/x-www-form-urlencoded
  _raw="POST
/

content-type:$_type
host:cas.aliyuncs.com
x-acs-action:$1
x-acs-content-sha256:$_hash
x-acs-date:$_stamp
x-acs-signature-nonce:$_nonce
x-acs-version:2020-04-07

$_names
$_hash"
  _rh=$(printf '%s' "$_raw" | _ali_cas_sha) || exit 1
  _sig=$(printf 'ACS3-HMAC-SHA256\n%s' "$_rh" | _ali_cas_mac "$(printf '%s' "$_cas_secret" | _ali_cas_hex)") || exit 1
  _response=$(_ali_cas_http "$2" https://cas.aliyuncs.com/ --data-binary @- \
    -H "Content-Type: $_type" -H 'Accept: application/json' -H "x-acs-action: $1" \
    -H "x-acs-content-sha256: $_hash" -H "x-acs-date: $_stamp" \
    -H "x-acs-signature-nonce: $_nonce" -H 'x-acs-version: 2020-04-07' \
    -H "Authorization: ACS3-HMAC-SHA256 Credential=$_cas_key,SignedHeaders=$_names,Signature=$_sig") || exit 1
  _response=$(printf '%s\n' "$_response" | _normalizeJson)
  if _contains "$_response" '"Code"[[:space:]]*:' || ! _contains "$_response" '"RequestId":"[^"][^"]*"'; then
    _err "Invalid CAS response for $1" >&2
    exit 1
  fi
  printf '%s\n' "$_response"
)

_ali_cas_oss_parse() {
  printf '%s\n' "$1" | grep -Eq '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]@oss-[a-z0-9-]+\.aliyuncs\.com:(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' ||
    { _err "Expected bucket@oss-REGION.aliyuncs.com:domain"; return 1; }
  _bucket=${1%%@*}
  _endpoint=${1#*@}
  _endpoint=${_endpoint%%:*}
  _region=${_endpoint#oss-}
  _region=${_region%.aliyuncs.com}
  _region=${_region%-internal}
  _domain=${1#*:}
}

_ali_cas_oss_previous() {
  awk -v domain="$1" 'BEGIN {RS="<"; FS=">"}
    $1=="Cname" {inside=1; name=id=""}
    inside && $1=="Domain" {name=$2}
    inside && $1=="CertId" {id=$2}
    $1=="/Cname" {
      if (inside && tolower(name)==tolower(domain) && id ~ /^[a-zA-Z0-9_-]*$/) {
        print id; found=1; exit
      }
      inside=0
    }
    END {if (!found) exit 1}'
}

# OSS V4 derives the signing key from the date and bucket region.
_ali_cas_oss_cname_request() (
  _stamp=$(date -u +%Y%m%dT%H%M%SZ)
  _day=${_stamp%T*}
  _scope="$_day/$_region/oss/aliyun_v4_request"
  _method=$1
  _payload=$2
  _query=cname
  _ct=
  set --
  if [ "$_method" = POST ]; then
    _query='cname&comp=add'
    _ct='content-type:application/xml
'
    set -- --data-binary @- -H 'Content-Type: application/xml'
  fi
  _raw="$_method
/$_bucket/
$_query
${_ct}x-oss-content-sha256:UNSIGNED-PAYLOAD
x-oss-date:$_stamp


UNSIGNED-PAYLOAD"
  _rh=$(printf '%s' "$_raw" | _ali_cas_sha) || exit 1
  _key=$(printf 'aliyun_v4%s' "$_cas_secret" | _ali_cas_hex)
  for _part in "$_day" "$_region" oss aliyun_v4_request; do
    _key=$(printf '%s' "$_part" | _ali_cas_mac "$_key") || exit 1
  done
  _sig=$(printf 'OSS4-HMAC-SHA256\n%s\n%s\n%s' "$_stamp" "$_scope" "$_rh" | _ali_cas_mac "$_key") || exit 1
  _ali_cas_http "$_payload" "https://$_bucket.$_endpoint/?$_query" "$@" \
    -H "x-oss-date: $_stamp" -H 'x-oss-content-sha256: UNSIGNED-PAYLOAD' \
    -H "Authorization: OSS4-HMAC-SHA256 Credential=$_cas_key/$_scope,Signature=$_sig"
)
