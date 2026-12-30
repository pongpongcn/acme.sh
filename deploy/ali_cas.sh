#!/usr/bin/env sh
# shellcheck disable=SC2154

# Upload a certificate to Alibaba Cloud CAS and optionally update OSS CNAMEs.
# Credentials are shared with dns_ali. Export Ali_Key and Ali_Secret once.
# acme.sh --deploy -d example.com --deploy-hook ali_cas
# Use exact OSS CNAMEs only. Separate multiple bindings with whitespace.
# Unset restores saved targets on renewal. An explicit empty value disables OSS.
# export ALIYUN_OSS_BINDINGS="bucket@oss-cn-hangzhou.aliyuncs.com:static.example.com"
# Ali_CAS_AcmeInstanceId defaults to a persistent ID shared by this account.conf.
# Ali_CAS_Cleanup=1 opts this domain into removing expired uploads owned by
# this instance after successful deployment. Set it to 0 to disable cleanup.

ali_cas_deploy() (
  set +x
  set -f
  export LC_ALL=C
  umask 077
  unset SAVED_ALIYUN_OSS_BINDINGS SAVED_Ali_CAS_Cleanup
  _ali_cas_run "$1" "$2" "$5"
)

_ali_cas_run() {
  _cdomain="$1"
  _ckey="$2"
  _cfullchain="$3"

  if [ ! -s "$_ckey" ] || [ ! -s "$_cfullchain" ]; then
    _err "Missing CAS private key or full chain"
    return 1
  fi

  # As in ali_vod, keep request diagnostics but avoid tracing private key bytes.
  _resethttp
  export ACME_HTTP_NO_REDIRECTS=1
  if [ "${DEBUG:-0}" -ge 2 ]; then
    DEBUG=1
  fi
  if [ "${LOG_LEVEL:-0}" -ge 3 ]; then
    LOG_LEVEL=2
  fi
  if [ "${SYS_LOG:-0}" -ge "$SYSLOG_LEVEL_DEBUG_3" ]; then
    SYS_LOG=$SYSLOG_LEVEL_DEBUG_2
  fi

  dnsapi_ali="$(_findHook "$_cdomain" "$_SUB_FOLDER_DNSAPI" dns_ali)" || return 1
  # shellcheck source=/dev/null
  if [ -z "$dnsapi_ali" ] || ! . "$dnsapi_ali"; then
    _err "Unable to load dns_ali.sh"
    return 1
  fi
  # Persist an explicit opt-out even if a later upload or OSS update fails.
  if [ -z "${Ali_CAS_Cleanup+x}" ]; then
    _getdeployconf Ali_CAS_Cleanup
  fi
  case "$Ali_CAS_Cleanup" in
  1) ;;
  0 | '')
    if [ -n "$(_readdomainconf SAVED_Ali_CAS_Cleanup)" ]; then
      _ali_cas_store Ali_CAS_Cleanup "" || return 1
    fi
    ;;
  *)
    _err "Ali_CAS_Cleanup must be 0 or 1"
    return 1
    ;;
  esac

  _prepare_ali_credentials || return 1
  # The shared helper can mask a failed write when clearing legacy keys.
  if [ "$(_readaccountconf_mutable Ali_Key)" != "$Ali_Key" ] ||
    [ "$(_readaccountconf_mutable Ali_Secret)" != "$Ali_Secret" ]; then
    _err "Could not save Alibaba Cloud credentials for renewal"
    return 1
  fi

  _getdeployconf Ali_CAS_REGION
  Ali_CAS_REGION=${Ali_CAS_REGION:-cn-hangzhou}
  if [ "$Ali_CAS_REGION" != cn-hangzhou ]; then
    _err "Expected Ali_CAS_REGION=cn-hangzhou"
    return 1
  fi
  _ali_cas_instance_id || return 1
  if [ -z "${ALIYUN_OSS_BINDINGS+x}" ]; then
    _getdeployconf ALIYUN_OSS_BINDINGS
  fi
  HTTP_HEADER=$(_mktemp_secure "") || return 1
  trap 'rm -f "$HTTP_HEADER"' EXIT
  trap 'exit 1' HUP INT TERM
  _ali_cas_oss_preflight || return 1
  _ali_cas_ensure_certificate || return 1
  _ali_cas_store Ali_CAS_REGION "$Ali_CAS_REGION" || return 1
  _ali_cas_store ALIYUN_OSS_BINDINGS "$_oss_targets" || return 1
  _ali_cas_oss_bind || return 1
  if [ "$Ali_CAS_Cleanup" = 1 ]; then
    _ali_cas_store Ali_CAS_Cleanup 1 || return 1
    _ali_cas_cleanup || _info "Warning: CAS cleanup incomplete. Deployment succeeded."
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
    Ali_CAS_AcmeInstanceId=$(_ali_nonce) || return 1
  fi
  case "$Ali_CAS_AcmeInstanceId" in
  '' | [!a-zA-Z0-9]* | *[!a-zA-Z0-9_.-]*)
    _err "Invalid Ali_CAS_AcmeInstanceId. Use letters, digits, dots, underscores or hyphens, starting with a letter or digit."
    return 1
    ;;
  esac
  if [ "${#Ali_CAS_AcmeInstanceId}" -gt 64 ]; then
    _err "Ali_CAS_AcmeInstanceId exceeds 64 characters"
    return 1
  fi
  if [ "$Ali_CAS_AcmeInstanceId" != "$_saved_id" ]; then
    _saveaccountconf_mutable Ali_CAS_AcmeInstanceId "$Ali_CAS_AcmeInstanceId" || return 1
    [ "$(_readaccountconf_mutable Ali_CAS_AcmeInstanceId)" = "$Ali_CAS_AcmeInstanceId" ] ||
      {
        _err "Cannot persist Ali_CAS_AcmeInstanceId"
        return 1
      }
  fi
  if [ -n "$_legacy_id" ]; then
    _clearaccountconf_mutable Ali_CAS_Instance || return 1
  fi
  return 0
}

_ali_cas_store() {
  if [ -n "$2" ]; then
    _savedeployconf "$1" "$2" || return 1
  else
    _cleardeployconf "$1" || return 1
  fi
  if [ "$(_readdomainconf "SAVED_$1")" != "$2" ]; then
    _err "Could not save $1"
    return 1
  fi
  return 0
}

_ali_cas_sha() {
  _digest sha256 hex | _ali_cas_check_hash
}

_ali_cas_hex() {
  _hex_dump | tr -d ' '
}

_ali_cas_mac() {
  _hmac sha256 "$1" hex | _ali_cas_check_hash
}

_ali_cas_check_hash() {
  _hex=$(_egrep_o '^[a-f0-9]*$') || return 1
  [ "${#_hex}" = 64 ] || return 1
  printf '%s' "$_hex"
}

_ali_cas_http() (
  # Never reuse an earlier success status if the next request fails.
  : >"$HTTP_HEADER" || exit 1
  if [ "$1" = GET ]; then
    _data=$(_get "$2") || exit 1
  else
    _bodyfile=$(_mktemp_secure "") || {
      _err "Cannot create secure request file"
      exit 1
    }
    trap 'rm -f "$_bodyfile"' EXIT
    trap 'exit 1' HUP INT TERM
    printf '%s' "$3" >"$_bodyfile" || exit 1
    _data=$(_post_file "$_bodyfile" "$2" "" POST "$4") || exit 1
  fi
  _status=$(awk '/^HTTP\// {sub(/\r$/, ""); code=$2} END {print code}' "$HTTP_HEADER")
  case "$_status" in
  2[0-9][0-9]) printf '%s' "$_data" ;;
  *)
    _code=$(printf '%s\n' "$_data" | _normalizeJson | _egrep_o '"(Code|RequestId)":"[a-zA-Z0-9._-]+"' | cut -d '"' -f 4 | tr '\n' ' ')
    if [ -z "$_code" ]; then
      _code=$(printf '%s' "$_data" | sed -n 's/.*<Code>\([^<]*\)<\/Code>.*/\1/p')
    fi
    _err "Aliyun HTTP $_status $(printf '%s' "$_code" | tr -cd 'A-Za-z0-9._ -' | cut -c1-120)" >&2
    exit 1
    ;;
  esac
)

# Match the leaf and management tags. The chain is only needed for uploads.
_ali_cas_ensure_certificate() {
  _owner=$(printf '%s' "$Ali_Key/$Ali_CAS_REGION/$_cdomain/$Ali_CAS_AcmeInstanceId" | _ali_cas_sha) || return 1
  _leaf_fp=$(_fingerprint "$_cfullchain" sha1) || return 1
  [ "${#_leaf_fp}" = 40 ] || return 1
  case "$_leaf_fp" in *[!A-Fa-f0-9]*) return 1 ;; esac
  _name=$(printf '%s' "$_cdomain" | sed 's/\*/wildcard/g;s/[^a-zA-Z0-9]/_/g')
  _valid=$(_ali_cas_candidates active) || {
    _err "Cannot query active CAS uploads"
    return 1
  }
  for _pair in $_valid; do
    _instance=${_pair#*:}
    _match=$(_ali_cas_tags "$_instance") ||
      {
        _err "Cannot verify CAS tags"
        return 1
      }
    if [ "$_match" = 1 ]; then
      _cid=${_pair%%:*}
      _info "Reusing CAS certificate $_cid"
      return 0
    fi
  done
  _ali_cas_upload
}

_ali_cas_upload() {
  _token=$(printf '%s' "$_owner$_leaf_fp" | _ali_cas_sha) || return 1
  _cert=$(_ali_urlencode_upper <"$_cfullchain") || return 1
  _key=$(_ali_urlencode_upper <"$_ckey") || return 1
  [ -n "$_cert" ] && [ -n "$_key" ] || return 1
  _name=$(printf '%.33s-%.8s-%.12s' "$_name" "$Ali_CAS_AcmeInstanceId" "$_token")
  _token=$(printf '%.32s' "$_token")
  _result=$(_ali_cas_rpc UploadUserCertificate) || return 1
  unset _key _cert
  _uploaded=$(printf '%s\n' "$_result" | _ali_cas_upload_ids) || {
    _err "Invalid CAS upload response"
    return 1
  }
  _cid=${_uploaded%%:*}
  _resource=${_uploaded#*:}
  # Tags can take a moment to appear. Verify ownership before binding or deleting.
  for _attempt in 1 2 3; do
    if _managed=$(_ali_cas_tags "$_resource") && [ "$_managed" = 1 ]; then
      _info "Uploaded CAS certificate $_cid and verified management tags"
      return 0
    fi
    [ "$_attempt" = 3 ] || _sleep 2
  done
  _err "Could not verify management tags for CAS certificate $_cid. Retaining the upload."
  return 1
}

_ali_cas_tags() (
  _json=$(_ali_cas_rpc ListTagResources "$1") || exit 1
  printf '%s\n' "$_json" | _ali_cas_page 0 "$1"
)

# RPC signs all form fields in ASCII order. Never pass the private key to a client argument.
_ali_cas_rpc() (
  _nonce=$(_ali_nonce) || exit 1
  _query="AccessKeyId=$Ali_Key&Action=$1"
  case "$1" in
  UploadUserCertificate)
    _query="$_query&Cert=$_cert&ClientToken=$_token&Format=JSON&Key=$_key&Name=$_name"
    ;;
  ListUserCertificateOrder)
    _query="$_query&CurrentPage=$_page&Format=JSON&Keyword=$_keyword&OrderType=UPLOAD&ShowSize=50"
    ;;
  ListTagResources)
    _query="$_query&Format=JSON&MaxResults=20&RegionId=$Ali_CAS_REGION&ResourceId.1=$2&ResourceType=instance"
    ;;
  DeleteUserCertificate)
    _query="$_query&CertId=$2&Format=JSON"
    ;;
  *) exit 1 ;;
  esac
  _query="$_query&SignatureMethod=HMAC-SHA1&SignatureNonce=$_nonce&SignatureVersion=1.0"
  case "$1" in
  UploadUserCertificate)
    _query="$_query&Tags.1.Key=ManagedBy&Tags.1.Value=acme.sh&Tags.2.Key=AcmeHook&Tags.2.Value=ali_cas"
    _query="$_query&Tags.3.Key=AcmeInstanceId&Tags.3.Value=$Ali_CAS_AcmeInstanceId"
    ;;
  ListUserCertificateOrder)
    if [ "$_mode" = expired ]; then
      _query="$_query&Status=EXPIRED"
    fi
    ;;
  esac
  _query="$_query&Timestamp=$(_ali_timestamp)&Version=2020-04-07"
  _secret=$(printf '%s&' "$Ali_Secret" | _ali_cas_hex)
  _sts="POST&%2F&$(printf '%s' "$_query" | _ali_urlencode_upper)"
  _signature=$(printf '%s' "$_sts" |
    _hmac sha1 "$_secret" | _base64)
  [ "$_signature" ] || exit 1
  _signature=$(printf '%s' "$_signature" | _ali_urlencode_upper) || exit 1
  unset _H1 _H2 _H3 _H4 _H5
  _response=$(_ali_cas_http POST https://cas.aliyuncs.com/ "$_query&Signature=$_signature" application/x-www-form-urlencoded) || exit 1
  _response=$(printf '%s\n' "$_response" | _normalizeJson)
  if _contains "$_response" '"Code" *:' || ! _contains "$_response" '"RequestId":"[^"][^"]*"'; then
    _err "Invalid CAS response for $1" >&2
    exit 1
  fi
  printf '%s\n' "$_response"
)

# CertId is used by OSS. ResourceId identifies the uploaded certificate for tag queries.
_ali_cas_upload_ids() {
  awk '
    { s=$0 }
    END {
      if (s !~ /^[ \t]*\{/) exit 1
      sub(/^[ \t]*\{[ \t]*/, "", s)
      while (match(s, /^"[^"\\]+"[ \t]*:[ \t]*("([^"\\]|\\.)*"|[0-9]+|true|false|null)/)) {
        field=substr(s,1,RLENGTH)
        s=substr(s,RLENGTH+1)
        if (field ~ /^"Code"/) exit 1
        if (field ~ /^"RequestId":"[^"]+"$/) request=1
        if (field ~ /^"ResourceId"/) {
          if (resource!="") exit 1
          sub(/^[^:]+:[ \t]*/, "", field)
          if (field !~ /^"cas-upload-[a-zA-Z0-9_-]+"$/) exit 1
          resource=substr(field,2,length(field)-2)
        }
        if (field ~ /^"(CertId|CertificateId)"/) {
          if (id!="") exit 1
          sub(/^[^:]+:[ \t]*/, "", field)
          if (field ~ /^"[1-9][0-9]*"$/) field=substr(field,2,length(field)-2)
          if (field !~ /^[1-9][0-9]*$/) exit 1
          id=field
        }
        if (s ~ /^[ \t]*}[ \t]*$/ && request && id!="" && resource!="") { print id ":" resource; exit 0 }
        if (!sub(/^[ \t]*,[ \t]*/, "", s)) exit 1
      }
      exit 1
    }'
}

# Parse the two CAS response schemas. Tokenize quoted values as a whole so
# text in a certificate name cannot supply fields or join adjacent records.
_ali_cas_page() {
  awk -v owner="$Ali_CAS_AcmeInstanceId" -v domain="$_cdomain" -v page="$1" -v resource="${2:-}" \
    -v mode="${3:-expired}" -v leaf="$_leaf_fp" '
    function token(   t) {
      sub(/^[ \t]+/, "", s)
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
        if (expired!="false" || fp!="\"" toupper(leaf) "\"" ||
            (status!="" && status!="\"ISSUED\"" && status!="\"WILLEXPIRED\"")) return
      } else if (expired!="true" || (status!="" && status!="\"EXPIRED\"")) return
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
      if (meta["\"RequestId\""] !~ /^"[^"]+"$/ || ("\"Code\"" in meta)) exit 1
      if (resource!="") {
        nextpage=meta["\"NextToken\""]
        if (sep!="}" || s !~ /^[ \t]*$/ || !taglist ||
            (nextpage!="" && nextpage!="\"\"" && nextpage!="null")) exit 1
        print tagged+0
        exit 0
      }
      total=meta["\"TotalCount\""]; size=meta["\"ShowSize\""]
      if (sep!="}" || s !~ /^[ \t]*$/ || !list ||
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
  case "$_mode" in active | expired) ;; *) exit 1 ;; esac
  _keyword=$(printf '%s' "$_cdomain" | _ali_urlencode_upper) || exit 1
  [ -n "$_keyword" ] || exit 1
  _page=1
  _total=
  while :; do
    _json=$(_ali_cas_rpc ListUserCertificateOrder) || exit 1
    _row=$(printf '%s\n' "$_json" | _ali_cas_page "$_page" "" "$_mode") || exit 1
    _count=${_row%% *}
    [ -n "$_count" ] || exit 1
    [ -z "$_total" ] || [ "$_total" = "$_count" ] || exit 1
    _total=$_count
    printf '%s' "${_row#"$_count"}"
    [ "$((_page * 50))" -lt "$_total" ] || break
    _page=$((_page + 1))
  done
)

# Validate every candidate before deleting any. A partial tag list is unsafe.
_ali_cas_cleanup() (
  _expired=$(_ali_cas_candidates expired) || exit 1
  _delete=
  _seen=
  _instances=
  for _pair in $_expired; do
    _id=${_pair%%:*}
    _instance=${_pair#*:}
    case " $_seen " in *" $_id "*) exit 1 ;; esac
    case " $_instances " in *" $_instance "*) exit 1 ;; esac
    _instances="$_instances $_instance"
    _seen="$_seen $_id"
    [ "$_id" != "$_cid" ] || continue
    _managed=$(_ali_cas_tags "$_instance") || exit 1
    if [ "$_managed" = 1 ]; then
      _delete="$_delete $_id"
    fi
  done
  if [ -z "$_delete" ]; then
    _info "No expired CAS uploads managed by ali_cas for $_cdomain"
  fi
  for _id in $_delete; do
    if _ali_cas_rpc DeleteUserCertificate "$_id" >/dev/null; then
      _info "Deleted expired CAS certificate $_id"
    else
      _info "Warning: CAS deletion failed for $_id. Will retry after next successful deployment."
    fi
  done
  exit 0
)

# Read every CNAME before uploading. Each plan entry ends in /previous-id.
_ali_cas_oss_preflight() {
  _oss_plan=
  _oss_seen=
  _oss_targets=
  _bindings=$(printf '%s' "$ALIYUN_OSS_BINDINGS" | tr '\r\n\t\013\014' ' ') || return 1
  for _item in $_bindings; do
    _ali_cas_oss_parse "$_item" || return 1
    _item=$(printf "%s" "$_item" | _lower_case) || return 1
    # Public and internal endpoints share a CNAME. Keep the first endpoint.
    _binding_id="$_oss_bucket@$_oss_region:${_item#*:}"
    case " $_oss_seen " in *" $_binding_id "*) continue ;; esac
    _oss_seen="$_oss_seen $_binding_id"
    _oss_targets="${_oss_targets:+$_oss_targets }$_item"
    _info "Checking OSS $_oss_domain"
    _xml=$(_ali_cas_oss_cname_request GET '') || return 1
    _prev=$(printf '%s' "$_xml" | _ali_cas_oss_previous "$_oss_domain") ||
      {
        _err "Missing OSS CNAME or invalid response for $_oss_domain"
        return 1
      }
    _oss_plan="$_oss_plan $_item/$_prev"
  done
  return 0
}

# Stop on the first failed write. Earlier targets may already use the new ID.
_ali_cas_oss_bind() {
  for _entry in $_oss_plan; do
    _ali_cas_oss_parse "${_entry%/*}" || return 1
    _prev=${_entry##*/}
    _new="$_cid-$Ali_CAS_REGION"
    [ "$_prev" != "$_new" ] || continue
    if [ -n "$_prev" ]; then
      _guard="<PreviousCertId>$_prev</PreviousCertId>"
    else
      # PutCname requires Force when there is no previous certificate.
      _guard='<Force>true</Force>'
    fi
    _xml="<BucketCnameConfiguration><Cname><Domain>$_oss_domain</Domain>"
    _xml="$_xml<CertificateConfiguration><CertId>$_new</CertId>$_guard"
    _xml="$_xml</CertificateConfiguration></Cname></BucketCnameConfiguration>"
    _ali_cas_oss_cname_request POST "$_xml" >/dev/null ||
      {
        _err "OSS update failed for $_oss_domain. Retaining CAS $_cid"
        return 1
      }
    _info "Updated OSS $_oss_domain"
  done
  return 0
}

_ali_cas_oss_parse() {
  # Keep the expression compatible with both egrep and the sed fallback.
  _target=$(printf '%s\n' "$1" | _egrep_o '^[a-z0-9][a-z0-9-][a-z0-9-]*[a-z0-9]@oss-[a-z0-9-][a-z0-9-]*[.]aliyuncs[.]com:[A-Za-z0-9-][A-Za-z0-9.-]*[.][A-Za-z0-9-][A-Za-z0-9-]*$') || _target=
  _oss_bucket=${1%%@*}
  _oss_endpoint=${1#*@}
  _oss_endpoint=${_oss_endpoint%%:*}
  _oss_region=${_oss_endpoint#oss-}
  _oss_region=${_oss_region%.aliyuncs.com}
  _oss_region=${_oss_region%-internal}
  _oss_domain=${1#*:}
  case "$_oss_domain" in
  -* | *- | *..* | *.-* | *-.*) _target= ;;
  esac
  case "$_oss_region" in
  '' | -* | *-) _target= ;;
  esac
  if [ -z "$_target" ] || [ "${#_oss_bucket}" -gt 63 ]; then
    _err "Expected bucket@oss-REGION.aliyuncs.com:exact.domain"
    return 1
  fi
}

_ali_cas_oss_previous() {
  # Only a complete ListCname response may authorize a first binding with Force.
  _xml=$(tr '\r\n\t' ' ') || return 1
  _xml=$(printf '%s\n' "$_xml" | sed '
    s/^ *//;s/^<?xml [^>]*?> *//;s/ *$//;s/> *</></g
    s|<IsWildCard> *\([a-z]*\) *</IsWildCard>|<IsWildCard>\1</IsWildCard>|g
    s/^<ListCnameResult xmlns="[^"]*">/<ListCnameResult>/
  ') || return 1
  case "$_xml" in
  '<ListCnameResult>'*'</ListCnameResult>') ;;
  *) return 1 ;;
  esac

  # Strip complete leaf elements, then the two containers in the OSS schema.
  _rest=$(printf '%s\n' "$_xml" | sed '
    s|<\([A-Za-z][A-Za-z0-9_]*\)>[^<]*</\1>||g
    s|<Certificate></Certificate>||g
    s|<Cname></Cname>||g
  ') || return 1
  [ "$_rest" = '<ListCnameResult></ListCnameResult>' ] || return 1

  _domain_pattern=$(printf '%s' "$1" | sed 's/[.]/[.]/g')
  _cname=$(printf '%s\n' "$_xml" | sed 's/<Cname>/\
&/g' | grep -i "<Domain>$_domain_pattern</Domain>.*</Cname>" |
    grep -v '<IsWildCard>true</IsWildCard>') || return 1
  case "$_cname" in
  *'<Cname>'*'<Cname>'* | *'<Domain>'*'<Domain>'* | *'<IsWildCard>'*'<IsWildCard>'*) return 1 ;;
  '<Cname>'*'</Cname>'*) ;;
  *) return 1 ;;
  esac
  _cname=${_cname%%</Cname>*}
  case "$_cname" in
  *'<IsWildCard>false</IsWildCard>'*) ;;
  *'<IsWildCard>'*) return 1 ;;
  esac
  case "$_cname" in
  *'<Certificate>'*'<Certificate>'* | *'<CertId>'*'<CertId>'*) return 1 ;;
  *'<Certificate>'*'<CertId>'*'</CertId>'*'</Certificate>'*)
    _id=$(printf '%s\n' "$_cname" | sed -n 's|.*<CertId>\([^<]*\)</CertId>.*|\1|p')
    case "$_id" in
    '' | *[!a-zA-Z0-9_-]*) return 1 ;;
    esac
    printf '%s' "$_id"
    ;;
  *'<Certificate>'* | *'<CertId>'*) return 1 ;;
  esac
}

# OSS V4 derives the signing key from the date and bucket region.
_ali_cas_oss_cname_request() (
  _stamp=$(date -u +%Y%m%dT%H%M%SZ) || exit 1
  _day=${_stamp%T*}
  _scope="$_day/$_oss_region/oss/aliyun_v4_request"
  _method=$1
  _payload=$2
  _query=cname
  _ct=
  if [ "$_method" = POST ]; then
    _query='cname&comp=add'
    _ct='content-type:application/xml
'
  fi
  _raw="$_method
/$_oss_bucket/
$_query
${_ct}x-oss-content-sha256:UNSIGNED-PAYLOAD
x-oss-date:$_stamp


UNSIGNED-PAYLOAD"
  _rh=$(printf '%s' "$_raw" | _ali_cas_sha) || exit 1
  _key=$(printf 'aliyun_v4%s' "$Ali_Secret" | _ali_cas_hex)
  for _part in "$_day" "$_oss_region" oss aliyun_v4_request; do
    _key=$(printf '%s' "$_part" | _ali_cas_mac "$_key") || exit 1
  done
  _sig=$(printf 'OSS4-HMAC-SHA256\n%s\n%s\n%s' "$_stamp" "$_scope" "$_rh" | _ali_cas_mac "$_key") || exit 1
  _H1="x-oss-date: $_stamp"
  _H2="x-oss-content-sha256: UNSIGNED-PAYLOAD"
  _H3="Authorization: OSS4-HMAC-SHA256 Credential=$Ali_Key/$_scope,Signature=$_sig"
  _H4=
  _H5=
  _ali_cas_http "$_method" "https://$_oss_bucket.$_oss_endpoint/?$_query" "$_payload" application/xml
)
