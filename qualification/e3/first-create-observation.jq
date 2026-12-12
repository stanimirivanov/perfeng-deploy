# Private owner-side input: the observed Secret on stdin. Emit only the
# existing #20 signing template. Operations supplies the continuous audit file.
def owner_review:
  . as $obj | $claim[0] as $c | $c.data as $d | $stage[0] as $s |
  [$s.rows[] | select(.requirementDigest == $d.requirementDigest)] as [$r] |
  $r.requirement as $req | $package[0] as $pkg |
  {descriptor:$s.descriptor,targetUid:$s.targetUid,requirementDigest:$r.requirementDigest,
   namespace:$req.namespace,secretName:$req.name,secretKey:$req.keys[0]} as $scope |
  select($s.stage == "foundations" and $req.stage == "foundations" and $req.kind == "Secret"
    and $req.role == "Storage and Operations" and ($req.keys|length)==1
    and any($req.consumers[]; .kind=="StatefulSet" and .name=="seaweedfs")
    and $r.evidenceScope.object.uid==$obj.metadata.uid
    and $r.evidenceScope.object.resourceVersion==$obj.metadata.resourceVersion) |
  select($c.metadata.name=="e3-server-dispatch" and $c.metadata.namespace==$req.namespace
    and $c.immutable==true and (($d|{descriptor,targetUid,requirementDigest,namespace,secretName,secretKey})==$scope) and $pkg.scope==$scope
    and $d.packageVersion==$pkg.packageVersion and ($d.attempt|type)=="string"
    and $obj.metadata.annotations["perfeng.io/attempt"]==$d.attempt and $obj.immutable==true
    and $obj.metadata.deletionTimestamp==null and $obj.kind=="Secret" and $obj.type=="Opaque"
    and $obj.metadata.name==$req.name and $obj.metadata.namespace==$req.namespace
    and ($pkg.files|keys)==$req.keys and $obj.data==($pkg.files|map_values(@base64))) |
  # Reject a replaced, rearmed or unacknowledged claim. Its one seal must
  # complete before the domain POST arrives, on the same continuous audit log.
  [$audit[] | select(.stage=="ResponseComplete" and .objectRef.namespace==$req.namespace
    and .objectRef.resource=="configmaps" and (.objectRef.name=="e3-server-dispatch" or .verb=="deletecollection")
    and .responseStatus.code>=200 and .responseStatus.code<300)] as $claimEvents |
  select(($claimEvents|map([.verb,.responseStatus.code]))==[["create",201],["patch",200]]
    and $claimEvents[1].user.uid==$d.actorUID) |
  [$audit[] | select(.objectRef.namespace==$req.namespace and .objectRef.resource=="secrets"
    and (.verb|IN("create","patch","update","delete","deletecollection")))] as $writes |
  # RequestReceived may have no object name. Pair every mutation in this scope
  # first, then identify the one successful, non-dry-run create.
  select(all($writes|group_by(.auditID)[]; length==2 and .[0].stage=="RequestReceived"
    and .[1].stage=="ResponseComplete" and .[0].user.uid==.[1].user.uid)) |
  [$writes[] | select(.stage=="ResponseComplete")] as $ends |
  select(all($ends[]; (.responseStatus.code|IN(201,403,409,422)))) |
  [$ends[] | select(.responseStatus.code==201)] as $created |
  select(($created|length)==1) | $created[0] as $e |
  select($e.verb=="create" and $e.requestURI==("/api/v1/namespaces/"+$req.namespace+"/secrets")
    and $e.requestReceivedTimestamp >= $claimEvents[1].stageTimestamp
    and $e.user.uid==$d.actorUID and $e.user.username==$d.actor and $e.objectRef.name==$req.name
    and $e.annotations["e3-first-create/attempt"]==$d.attempt) |
  {object:$r.evidenceScope.object,attempt:$d.attempt,createAuditID:$e.auditID,evidenceJWT:$r.evidenceJWT};
try owner_review catch empty
