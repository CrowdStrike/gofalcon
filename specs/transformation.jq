# Rename OpenAPI spec title to "CrowdStrike API Specification"
  .info.title = "CrowdStrike API Specification"

# Fix the file downloads: invalid swagger for file downloads
  |  .definitions."domain.DownloadItem"."type"="string"
  | .definitions."domain.DownloadItem"."format"="binary"
  | .paths."/intel/entities/report-files/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/intel/entities/rules-latest-files/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/intel/entities/rules-files/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/intel/entities/mitre-reports/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/intel/entities/malware-mitre-reports/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/real-time-response/entities/extracted-file-contents/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/reports/entities/report-executions-download/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  # NGSIEM lookup-file downloads produce application/octet-stream but declare no 200 schema, so the
  # generated OK struct only reads headers and discards the file body. Declare the binary schema so
  # the body streams into an io.Writer payload, matching the other file-download endpoints above.
  | .paths."/ngsiem-content/entities/lookupfiles/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/humio/api/v1/repositories/{repository}/files/{filename}"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/humio/api/v1/repositories/{repository}/files/{package}/{filename}"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/humio/api/v1/repositories/{repository}/files/{namespace}/{package}/{filename}"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  # Fix workflow definition export (issue #440): the spec types every response of this endpoint
  # as an integer array, so the generated payload is []int64 and cannot capture the exported
  # YAML/JSON workflow document. Remap the success responses (200/299) to the binary DownloadItem
  # so callers can read the export into an io.Writer, and the error responses to msa.ReplyMetaOnly
  # so failures deserialize instead of erroring while consuming into []int64.
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."200"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."299"."schema"={"$ref": "#/definitions/domain.DownloadItem"}
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."400"."schema"={"$ref": "#/definitions/msa.ReplyMetaOnly"}
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."404"."schema"={"$ref": "#/definitions/msa.ReplyMetaOnly"}
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."500"."schema"={"$ref": "#/definitions/msa.ReplyMetaOnly"}
  # The export endpoint negotiates its body format (produces: application/yaml, application/json),
  # so a caller streaming the response into an io.Writer cannot otherwise tell whether it received
  # YAML or JSON. The spec declares no response headers, so the generated OK struct drops them.
  # Declare Content-Type and Content-Disposition so the OK struct exposes ContentType/
  # ContentDisposition and readResponse hydrates them, letting the caller detect the format and the
  # exported filename straight from the download response.
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."200"."headers"."Content-Type" = {"type": "string", "description": "Media type of the exported definition, e.g. application/yaml or application/json"}
  | .paths."/workflows/entities/definitions/export/v1"."get"."responses"."200"."headers"."Content-Disposition" = {"type": "string", "description": "Attachment disposition carrying the exported filename, e.g. attachment;filename=<workflow>.yaml"}
  # StreamInvocationResponseV1 streams the agent invocation response over text/event-stream, but the
  # spec declares no 200, so the generated client treats every success as an API error. Declare a
  # streamable 200 body so it reads into an io.Writer payload.
  | .paths."/agentic-studio-streaming/entities/agent-invocations/v1"."get"."responses"."200"={"description": "OK", "schema": {"$ref": "#/definitions/domain.DownloadItem"}}
  # DownloadFeedArchive answers with a 308 to a presigned S3 URL, and net/http follows it, so the
  # client reads S3's 200 carrying the archive. The spec declares no 200, so the generated client
  # turns every successful download into an API error and has nowhere to put the bytes. Declare a
  # binary 200 so the archive streams into an io.Writer payload.
  | .paths."/indicator-feed/entities/feed-download/v1"."get"."responses"."200"={"description": "OK", "schema": {"$ref": "#/definitions/domain.DownloadItem"}}
  # The report-executions-download 200 response carries Content-Type and Content-Disposition
  # (verified live: application/json and attachment;filename=<report>.json), but the spec declares
  # neither, so the generated OK struct drops them. A report can be delivered in different formats
  # (produces: */*); Content-Type and the Content-Disposition filename let a caller detect the
  # format straight from the download response, so both headers are load-bearing for a caller that
  # writes the body to a file. Declare them so the OK struct exposes ContentType/ContentDisposition
  # and readResponse hydrates them.
  | .paths."/reports/entities/report-executions-download/v1"."get"."responses"."200"."headers"."Content-Type" = {"type": "string", "description": "Media type of the downloaded report"}
  | .paths."/reports/entities/report-executions-download/v1"."get"."responses"."200"."headers"."Content-Disposition" = {"type": "string", "description": "Attachment disposition carrying the report filename, e.g. attachment;filename=<report>.json"}
  # Fix overflow on json number (more than 63 bits are needed hold this field)
  | .definitions."domain.APIEvaluationLogicItemV1".properties.id."x-go-type"={type: "Number", import: {package: "encoding/json"}, hints: {noValidation: true}}
  | .definitions."domain.APISimplifiedEvaluationLogicItemV1".properties.id."x-go-type"={type: "Number", import: {package: "encoding/json"}, hints: {noValidation: true}}

  # Rename msaspec.* types to msa.* types
  # Conditionally create msa.* definitions only if msaspec.* exists and msa.* does not exist
  | if .definitions | (has("msaspec.Error") and (has("msa.APIError") | not)) then
      .definitions."msa.APIError" = .definitions."msaspec.Error"
    else . end
  | if .definitions | (has("msaspec.Paging") and (has("msa.Paging") | not)) then
      .definitions."msa.Paging" = .definitions."msaspec.Paging"
    else . end
  | if .definitions | (has("msaspec.MetaInfo") and (has("msa.MetaInfo") | not)) then
      .definitions."msa.MetaInfo" = .definitions."msaspec.MetaInfo"
    else . end
  # Rename msaspec types to msa types. These are two names for the same type.
  | walk(
    if type == "object" and has("$ref") then
      if ."$ref" == "#/definitions/msaspec.Error" then ."$ref" = "#/definitions/msa.APIError"
      elif ."$ref" == "#/definitions/msaspec.MetaInfo" then ."$ref" = "#/definitions/msa.MetaInfo"
      elif ."$ref" == "#/definitions/msaspec.Paging" then ."$ref" = "#/definitions/msa.Paging"
      else . end
    else . end
    )
  | del(.definitions."msaspec.Error")
  | del(.definitions."msaspec.Paging")
  | del(.definitions."msaspec.MetaInfo")
  | .definitions."domain.RuleMetaInfo".properties.pagination."$ref" = "#/definitions/msa.Paging"
  | .definitions."domain.MsaMetaInfo".properties.pagination."$ref" = "#/definitions/msa.Paging"

  # QueryIntelActorEntities (GET /intel/combined/actors/v1) returns meta.pagination the
  # standard way (flat pagination/query_time/trace_id siblings), but the spec typed its
  # meta as actor.MsaMetaInfoWithPaging — a struct-embedding artifact that nests the real
  # fields under a literal "MsaMetaInfo" key and duplicates paging, so meta.pagination never
  # decodes. Point meta at msa.MetaInfo (the shape sibling intel ops like QueryIntelReportEntities
  # already use) and drop the malformed definition.
  | .definitions."actor.ActorPaginatedResponse".properties.meta = {
      "description": "Meta information of a request, including traceID of the request and pagination information",
      "$ref": "#/definitions/msa.MetaInfo"
    }
  | del(.definitions."actor.MsaMetaInfoWithPaging")

# Identity Protection GraphQL endpoint drops its response body: the spec's 200
# response declares only headers, no schema, so the generated OK struct has no
# Payload and the {data, errors, extensions} GraphQL body is discarded. Define a
# free-form response model and wire it as the 200 schema so the body is decoded.
  | .definitions."swagger.GraphQLResponse" = {
      "type": "object",
      "properties": {
        "data": {"type": "object", "description": "GraphQL query result data. Shape depends on the submitted query."},
        "errors": {"type": "array", "description": "GraphQL execution errors, when present.", "items": {"type": "object"}},
        "extensions": {"type": "object", "description": "GraphQL response extensions (e.g. rate-limit accounting)."}
      }
    }
  | .paths."/identity-protection/combined/graphql/v1".post.responses."200".schema = {"$ref": "#/definitions/swagger.GraphQLResponse"}

# Misc fixes
  | .paths."/intel/entities/rules-latest-files/v1".get.parameters |= . + [{type: "string", description: "Download Only if changed since", name: "If-Modified-Since", "in": "header"}]
  | .paths."/intel/entities/rules-latest-files/v1".get.responses."304" = {description: "Not Modified"}
  | .paths."/oauth2/token".post.responses."201".headers["X-CS-Region"] = {type: "string"}
  | .paths."/policy/queries/sensor-update-kernels/{distinct_field}/v1" = .paths."/policy/queries/sensor-update-kernels/{distinct-field}/v1"
  | del(.paths."/policy/queries/sensor-update-kernels/{distinct-field}/v1")
  | .paths."/policy/queries/sensor-update-kernels/{distinct_field}/v1".get.parameters[0].name = "distinct_field"

  # IOA Rule Groups Combined API has incorrect swagger response object: list of ids instead of list of objects
  | .paths."/ioarules/queries/rule-groups-full/v1".get.responses."200" = .paths."/ioarules/entities/rule-groups/v1".get.responses."200"
  | .paths."/policy/entities/ioa-exclusions/v1".post.responses."201" = .paths."/policy/entities/ioa-exclusions/v1".post.responses."200"
  | del(.paths."/policy/entities/ioa-exclusions/v1".post.responses."200")

  # Add response code "202" to "/devices/entities/devices/tags/v1" endpoint
  | .paths."/devices/entities/devices/tags/v1".patch.responses."202" = .paths."/devices/entities/devices/tags/v1".patch.responses."200"


  # CGP should be Gcp
  | .paths."/cloud-connect-gcp/entities/account/v1".get.operationId = "GetD4CGcpAccount"
  | .paths."/cloud-connect-gcp/entities/account/v1".post.operationId = "CreateD4CGcpAccount"
  | .paths."/cloud-connect-gcp/entities/user-scripts/v1".get.operationId = "GetD4CGcpUserScripts"

  # Rename spotlight-vulnerabilities and spotlight-evaluation-logic collections back to vulnerabilities & vulnerabilities-evaluation-logic
  # looks like spotlight is staying to reverting it again... keeping this code incase it can be used some other time.
  # | walk(
  #     if type == "object" and .tags and (.tags | index("spotlight-vulnerabilities")) then
  #       .tags |= map(gsub("spotlight-vulnerabilities"; "vulnerabilities"))
  #     elif type == "object" and .tags and (.tags | index("spotlight-evaluation-logic")) then
  #       .tags |= map(gsub("spotlight-evaluation-logic"; "vulnerabilities-evaluation-logic"))
  #     else
  #       .
  #     end
  #   )

# Fix saas security - check for paths starting with /saas-security/
| .paths |= with_entries(
    if .key | startswith("/saas-security/") then
      .value |= walk(
        if type == "object" and has("tags") and (.tags | type) == "array" then
          .tags = ["saas security"]
        else
          .
        end
      )
    else
      .
    end
  )


  # Revert msaspec.QueryResponse back to msa.QueryResponse for falconcomplete-dashboard
  | if .paths."/falcon-complete-dashboards/queries/alerts/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/alerts/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/devicecount-collections/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/devicecount-collections/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/allowlist/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/allowlist/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/blocklist/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/blocklist/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/detects/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/detects/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/escalations/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/escalations/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/incidents/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/incidents/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end
  | if .paths."/falcon-complete-dashboards/queries/remediations/v1".get.responses."200".schema."$ref" == "#/definitions/msaspec.QueryResponse" then .paths."/falcon-complete-dashboards/queries/remediations/v1".get.responses."200".schema |= {"$ref": "#/definitions/msa.QueryResponse"} else . end

  # Revert changes.GetChangesResponse back to public.GetChangesResponse for filevantage
  | if .paths."/filevantage/entities/changes/v2".get.responses."200".schema."$ref" == "#/definitions/changes.GetChangesResponse" then
      .paths."/filevantage/entities/changes/v2".get.responses."200".schema = {"$ref": "#/definitions/public.GetChangesResponse"}
      |.definitions."public.GetChangesResponse" = .definitions."changes.GetChangesResponse"
      |del(.definitions."changes.GetChangesResponse") else . end

  # Make message-center use consistent return type
  | if .paths."/message-center/aggregates/cases/GET/v1".post.responses."403".schema."$ref" == "#/definitions/msa.ReplyMetaOnly" then
      .paths."/message-center/aggregates/cases/GET/v1".post.responses."403".schema = {"$ref": "#/definitions/msaspec.ResponseFields"}
    else . end

  # Custom Storage "custom-type" rename
  | .definitions."CustomStorageObjectKeys" = .definitions."CustomType_1255839303"
  | del(.definitions."CustomType_1255839303")
  | if .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects".get.responses."200".schema."$ref" == "#/definitions/CustomType_1255839303" then
      .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects".get.responses."200".schema = {"$ref": "#/definitions/CustomStorageObjectKeys"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/objects".get.responses."200".schema."$ref" == "#/definitions/CustomType_1255839303" then
      .paths."/customobjects/v1/collections/{collection_name}/objects".get.responses."200".schema = {"$ref": "#/definitions/CustomStorageObjectKeys"}  else . end
  | if .paths."/customobjects/v1/collections".get.responses."200".schema."$ref" == "#/definitions/CustomType_1255839303" then
      .paths."/customobjects/v1/collections".get.responses."200".schema = {"$ref": "#/definitions/CustomStorageObjectKeys"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/schemas".get.responses."200".schema."$ref" == "#/definitions/CustomType_1255839303" then
      .paths."/customobjects/v1/collections/{collection_name}/schemas".get.responses."200".schema = {"$ref": "#/definitions/CustomStorageObjectKeys"}  else . end

  | .definitions."CustomStorageResponse" = .definitions."CustomType_3191042536"
  | del(.definitions."CustomType_3191042536")
  | if .paths."/customobjects/v1/collections/{collection_name}/objects".post.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/objects".post.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/objects/{object_key}".put.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/objects/{object_key}".put.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/objects/{object_key}".delete.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/objects/{object_key}".delete.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/objects/{object_key}/metadata".get.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/objects/{object_key}/metadata".get.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects".post.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects".post.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects/{object_key}".put.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects/{object_key}".put.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects/{object_key}".delete.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects/{object_key}".delete.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end
  | if .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects/{object_key}/metadata".get.responses."200".schema."$ref" == "#/definitions/CustomType_3191042536" then
      .paths."/customobjects/v1/collections/{collection_name}/{collection_version}/objects/{object_key}/metadata".get.responses."200".schema = {"$ref": "#/definitions/CustomStorageResponse"}  else . end

  # Better operationId for workflows collection
  | .paths."/workflows/entities/execute/v1".post.operationId = "Execute"
  | .paths."/workflows/entities/execution-actions/v1".post.operationId = "ExecutionAction"
  | .paths."/workflows/entities/execution-results/v1".get.operationId = "ExecutionResults"
  | .paths."/workflows/system-definitions/deprovision/v1".post.operationId = "Deprovision"
  | .paths."/workflows/system-definitions/promote/v1".post.operationId = "Promote"
  | .paths."/workflows/system-definitions/provision/v1".post.operationId = "Provision"

  # Better operationId for foundry-logscale collection
  | .paths."/loggingapi/combined/repos/v1".get.operationId = "ListRepos"
  | .paths."/loggingapi/entities/data-ingestion/ingest/v1".post.operationId = "IngestData"
  | .paths."/loggingapi/entities/saved-searches/execute-dynamic/v1".post.operationId = "ExecuteDynamic"
  | .paths."/loggingapi/entities/saved-searches/execute/v1".get.operationId = "GetSearchResults"
  | .paths."/loggingapi/entities/saved-searches/execute/v1".post.operationId = "Execute"
  | .paths."/loggingapi/entities/saved-searches/ingest/v1".post.operationId = "Populate"
  | .paths."/loggingapi/entities/saved-searches/job-results-download/v1".get.operationId = "DownloadResults"
  | .paths."/loggingapi/entities/views/v1".get.operationId = "ListViews"

  # Better operationId for unidentified-containers collection
  | .paths."/container-security/aggregates/unidentified-containers/count-by-date/v1".get.operationId = "CountByDateRange"
  | .paths."/container-security/aggregates/unidentified-containers/count/v1".get.operationId = "Count"
  | .paths."/container-security/combined/unidentified-containers/v1".get.operationId = "Search"

  # Better operationId for snapshots-registration collection
  | .paths."/snapshots/entities/accounts/v1".post.operationId = "Register"

  # Better operationId for scheduled-reports collection
  | .paths."/reports/entities/scheduled-reports/execution/v1".post.operationId = "Execute"
  | .paths."/reports/entities/scheduled-reports/v1".get.operationId = "QueryById"
  | .paths."/reports/queries/scheduled-reports/v1".get.operationId = "Query"

  # Better operationId for alerts collection
  | .paths."/alerts/queries/alerts/v2".get.operationId = "QueryV2"
  | .paths."/alerts/entities/alerts/v3".patch.operationId = "UpdateV3"
  | .paths."/alerts/aggregates/alerts/v2".post.operationId = "GetAggregateV2"
  | .paths."/alerts/entities/alerts/v2".post.operationId = "GetV2"

  # Rename the "models" tag to "agentic-models". The bare "models" tag generates a
  # falcon/client/models package that shadows the shared falcon/models package,
  # producing a repo-wide import cycle. Rename to match the other agentic-studio collections.
  | .paths."/agentic-studio/entities/models/v1".get.tags = ["agentic-models"]
  | .paths."/agentic-studio/queries/models/v1".get.tags = ["agentic-models"]

  # jsonschema.FormatDef has a property named "Validate", which collides with the
  # Validate(formats) method go-swagger generates on every model ("field and method with
  # the same name Validate"). Rename the Go field only; the JSON wire key stays "Validate".
  | .definitions."jsonschema.FormatDef".properties.Validate += {"x-go-name": "ValidateFunc"}

  # Better operationId for kubernetes-protection collection
  | .paths."/container-security/combined/clusters/v1".get.operationId = "ClusterCombined"
  | .paths."/container-security/aggregates/clusters/count/v1".get.operationId = "ClusterCount"
  | .paths."/container-security/aggregates/enrichment/clusters/entities/v1".get.operationId = "ClusterEnrichment"
  | .paths."/container-security/aggregates/clusters/count-by-date/v1".get.operationId = "ClustersByDateRangeCount"
  | .paths."/container-security/aggregates/clusters/count-by-kubernetes-version/v1".get.operationId = "ClustersByKubernetesVersionCount"
  | .paths."/container-security/aggregates/clusters/count-by-status/v1".get.operationId = "ClustersByStatusCount"
  | .paths."/container-security/combined/containers/v1".get.operationId = "ContainerCombined"
  | .paths."/container-security/aggregates/containers/count/v1".get.operationId = "ContainerCount"
  | .paths."/container-security/aggregates/containers/count-by-registry/v1".get.operationId = "ContainerCountByRegistry"
  | .paths."/container-security/aggregates/enrichment/containers/entities/v1".get.operationId = "ContainerEnrichment"
  | .paths."/container-security/aggregates/containers/image-detections-count-by-date/v1".get.operationId = "ContainerImageDetectionsCountByDate"
  | .paths."/container-security/aggregates/images/most-used/v1".get.operationId = "ContainerImagesByMostUsed"
  | .paths."/container-security/aggregates/containers/images-by-state/v1".get.operationId = "ContainerImagesByState"
  | .paths."/container-security/aggregates/containers/vulnerability-count-by-severity/v1".get.operationId = "ContainerVulnerabilitiesBySeverityCount"
  | .paths."/container-security/aggregates/containers/count-by-date/v1".get.operationId = "ContainersByDateRangeCount"
  | .paths."/container-security/aggregates/containers/sensor-coverage/v1".get.operationId = "ContainersSensorCoverage"
  | .paths."/container-security/combined/deployments/v1".get.operationId = "DeploymentCombined"
  | .paths."/container-security/aggregates/deployments/count/v1".get.operationId = "DeploymentCount"
  | .paths."/container-security/aggregates/enrichment/deployments/entities/v1".get.operationId = "DeploymentEnrichment"
  | .paths."/container-security/aggregates/deployments/count-by-date/v1".get.operationId = "DeploymentsByDateRangeCount"
  | .paths."/container-security/aggregates/images/count-by-distinct/v1".get.operationId = "DistinctContainerImageCount"
  | .paths."/container-security/aggregates/kubernetes-ioms/count-by-date/v1".get.operationId = "KubernetesIomByDateRange"
  | .paths."/container-security/aggregates/kubernetes-ioms/count/v1".get.operationId = "KubernetesIomCount"
  | .paths."/container-security/entities/kubernetes-ioms/v1".get.operationId = "KubernetesIomEntities"
  | .paths."/container-security/combined/nodes/v1".get.operationId = "NodeCombined"
  | .paths."/container-security/aggregates/nodes/count/v1".get.operationId = "NodeCount"
  | .paths."/container-security/aggregates/enrichment/nodes/entities/v1".get.operationId = "NodeEnrichment"
  | .paths."/container-security/aggregates/nodes/count-by-cloud/v1".get.operationId = "NodesByCloudCount"
  | .paths."/container-security/aggregates/nodes/count-by-container-engine-version/v1".get.operationId = "NodesByContainerEngineVersionCount"
  | .paths."/container-security/aggregates/nodes/count-by-date/v1".get.operationId = "NodesByDateRangeCount"
  | .paths."/container-security/combined/pods/v1".get.operationId = "PodCombined"
  | .paths."/container-security/aggregates/pods/count/v1".get.operationId = "PodCount"
  | .paths."/container-security/aggregates/enrichment/pods/entities/v1".get.operationId = "PodEnrichment"
  | .paths."/container-security/aggregates/pods/count-by-date/v1".get.operationId = "PodsByDateRangeCount"
  | .paths."/container-security/combined/container-images/v1".get.operationId = "RunningContainerImages"
  | .paths."/container-security/aggregates/containers/count-vulnerable-images/v1".get.operationId = "VulnerableContainerImageCount"
  | .paths."/container-security/combined/kubernetes-ioms/v1".get.operationId = "KubernetesIomEntitiesCombined"
  | .paths."/container-security/queries/kubernetes-ioms/v1".get.operationId = "QueryKubernetesIoms"

# The k8sassets enrichment responses (cluster/container/deployment/node/pod) declare
# their results array under the property "EnrichmentData", but the API returns the
# standard Falcon envelope key "resources". As specified the generated Payload never
# populates. Rename the property and its required entry to "resources" for all five.
  | reduce (
      "k8sassets.ClusterEnrichmentResponse",
      "k8sassets.ContainerEnrichmentResponse",
      "k8sassets.DeploymentEnrichmentResponse",
      "k8sassets.NodeEnrichmentResponse",
      "k8sassets.PodEnrichmentResponse"
    ) as $def (.;
      .definitions[$def].properties.resources = .definitions[$def].properties.EnrichmentData
      | del(.definitions[$def].properties.EnrichmentData)
      | .definitions[$def].required = (.definitions[$def].required | map(if . == "EnrichmentData" then "resources" else . end))
    )

# Allow an empty string be passed to assignment_rule
 | .definitions."host_groups.UpdateGroupReqV1".properties.assignment_rule += {"x-nullable": true}

 # Allow expiration to be nullable
 | .definitions."api.IndicatorCreateReqV1".properties.expiration += {"x-nullable": true}
 | .definitions."api.IndicatorUpdateReqV1".properties.expiration += {"x-nullable": true}

 # Allow description, severity, and source to be nullable so callers can reset them
 | .definitions."api.IndicatorUpdateReqV1".properties.description += {"x-nullable": true}
 | .definitions."api.IndicatorUpdateReqV1".properties.severity += {"x-nullable": true}
 | .definitions."api.IndicatorUpdateReqV1".properties.source += {"x-nullable": true}

 # 202 is a valid response for /real-time-response/entities/scripts/v1 patch
| .paths."/real-time-response/entities/scripts/v1".patch.responses."202" = .paths."/real-time-response/entities/scripts/v1".patch.responses."200"
| del(.paths."/real-time-response/entities/scripts/v1".patch.responses."200")

# 200 is a valid response from /real-time-response/entities/queued-sessions/command/v1
| .paths."/real-time-response/entities/queued-sessions/command/v1".delete.responses."200" = .paths."/real-time-response/entities/put-files/v1".delete.responses."200"

# last_seen and first_seen should be a string
| .definitions."models.Container".properties.first_seen.type = "string"
| .definitions."models.Container".properties.last_seen.type = "string"

# The Container API still returns these fields under their pre-v0.22.0 wire names,
# so the renamed properties in the upstream spec decode as empty. Restore the old
# wire names (and v0.21.1 nullability) so the values decode again. See issue #716.
| .definitions."models.Container".properties.container_id = .definitions."models.Container".properties.id
| del(.definitions."models.Container".properties.id)
| .definitions."models.Container".required = [.definitions."models.Container".required[] | if . == "id" then "container_id" else . end]
| .definitions."models.Container".properties.container_name = (.definitions."models.Container".properties.name + {"x-nullable": true, "x-omitempty": false})
| del(.definitions."models.Container".properties.name)
| .definitions."models.Container".properties.image_repository = (.definitions."models.Container".properties.image_repo + {"x-nullable": true, "x-omitempty": false})
| del(.definitions."models.Container".properties.image_repo)
| .definitions."models.Container".properties.node_uid = (.definitions."models.Container".properties.node_id + {"x-nullable": true, "x-omitempty": false})
| del(.definitions."models.Container".properties.node_id)
| .definitions."models.Container".properties.cloud_name = (.definitions."models.Container".properties.cloud + {"x-nullable": true, "x-omitempty": false})
| del(.definitions."models.Container".properties.cloud)
| .definitions."models.Container".properties.ports = .definitions."models.Container".properties.port_list
| del(.definitions."models.Container".properties.port_list)

# The Container API also returns these five fields, which the upstream spec omits
# entirely, so they decode as nothing. Re-add them with the nullability v0.21.1
# generated. They stay out of the definition's required array on purpose: the API
# omits cloud_instance_id, cloud_service and kac_agent_id on a large share of
# records, so marking them required would make Validate() fail on real responses.
| .definitions."models.Container".properties.ai_related = {"type": "boolean", "x-nullable": true, "x-omitempty": false}
| .definitions."models.Container".properties.app_name = {"type": "string", "x-nullable": true, "x-omitempty": false}
| .definitions."models.Container".properties.cloud_instance_id = {"type": "string", "x-nullable": true, "x-omitempty": false}
| .definitions."models.Container".properties.cloud_service = {"type": "string", "x-nullable": true, "x-omitempty": false}
| .definitions."models.Container".properties.kac_agent_id = {"type": "string", "x-nullable": true, "x-omitempty": false}

# add intel.CVSSv2 model definition
| .definitions."intel.CVSSv2" = {
    "properties": {
        "access_complexity": {"type": "string"},
        "access_vector": {"type": "string"},
        "authentication": {"type": "string"},
        "availability_impact": {"type": "string"},
        "score": {"type": "number", "format": "double"},
        "confidentiality_impact": {"type": "string"},
        "integrity_impact": {"type": "string"},
        "severity": {"type": "string"}
    }
}

# add intel.CVSSv3 model definition
| .definitions."intel.CVSSv3" = {
    "properties": {
        "attack_complexity": {"type": "string"},
        "attack_vector": {"type": "string"},
        "availability_impact": {"type": "string"},
        "score": {"type": "number", "format": "double"},
        "confidentiality_impact": {"type": "string"},
        "integrity_impact": {"type": "string"},
        "privileges_required": {"type": "string"},
        "scope": {"type": "string"},
        "severity": {"type": "string"},
        "user_interaction": {"type": "string"}
    }
}

# update Intel.GetVulnerabilities to use intel.CVSS models
| .definitions."domain.Vulnerability".properties."cvss_v2_base" = {
    "description": "Vulnerability severity score, according to Common Vulnerability Scoring System V2",
    "$ref": "#/definitions/intel.CVSSv2"
}
| .definitions."domain.Vulnerability".properties."cvss_v3_base" = {
    "description": "Vulnerability severity score, according to Common Vulnerability Scoring System V3",
    "$ref": "#/definitions/intel.CVSSv3"
}

# fix Alerts service collection
| .definitions."detectsapi.PostEntitiesAlertsV1Response" = .definitions."detectsapi.PostEntitiesAlertsV1ResponseSwagger"
| del(.definitions."detectsapi.PostEntitiesAlertsV1ResponseSwagger")
| .definitions."detectsapi.PostEntitiesAlertsV1Response".properties.resources.items = {"$ref": "#/definitions/detects.Alert"}
| .paths."/alerts/entities/alerts/v1".post.responses."200".schema = {"$ref": "#/definitions/detectsapi.PostEntitiesAlertsV1Response"}
| .paths."/alerts/entities/alerts/v1".post.responses."400".schema = {"$ref": "#/definitions/detectsapi.PostEntitiesAlertsV1Response"}
| .paths."/alerts/entities/alerts/v1".post.responses."500".schema = {"$ref": "#/definitions/detectsapi.PostEntitiesAlertsV1Response"}
| .definitions."detectsapi.PostEntitiesAlertsV2Response" = .definitions."detectsapi.PostEntitiesAlertsV2ResponseSwagger"
| del(.definitions."detectsapi.PostEntitiesAlertsV2ResponseSwagger")
| .definitions."detectsapi.PostEntitiesAlertsV2Response".properties.resources.items = {"$ref": "#/definitions/detects.Alert"}
| .paths."/alerts/entities/alerts/v2".post.responses."200".schema = {"$ref": "#/definitions/detectsapi.PostEntitiesAlertsV2Response"}
| .paths."/alerts/entities/alerts/v2".post.responses."400".schema = {"$ref": "#/definitions/detectsapi.PostEntitiesAlertsV2Response"}
| .paths."/alerts/entities/alerts/v2".post.responses."500".schema = {"$ref": "#/definitions/detectsapi.PostEntitiesAlertsV2Response"}
| .definitions."detects.Alert" = .definitions."detects.ExternalAlert"
| .definitions."detectsapi.PostCombinedAlertsV1ResponseSwagger".properties.resources.items = {"$ref": "#/definitions/detects.Alert"}
| del(.definitions."detects.ExternalAlert")
| .definitions."detects.Alert".additionalProperties = true
| .definitions."detects.Alert".properties += {
  "alleged_filetype": {"type": "string"},
  "cmdline": {"type": "string"},
  "control_graph_id": {"type": "string"},
  "filename": {"type": "string"},
  "filepath": {"type": "string"},
  "ioc_description": {"type": "string"},
  "ioc_source": {"type": "string"},
  "ioc_type": {"type": "string"},
  "ioc_value": {"type": "string"},
  "md5": {"type": "string"},
  "cloud_indicator": {"type": "string"},
  "context_timestamp": {"type": "string", "format": "date-time"},
  "control_graph_id": {"type": "string"},
  "crawl_edge_ids": {"type": "object", "properties": {"Sensor": {"type": "array", "items": {"type": "string"}}}},
  "crawl_vertex_ids": {"type": "object", "properties": {"Sensor": {"type": "array", "items": {"type": "string"}}}},
  "falcon_host_link": {"type": "string"},
  "filename": {"type": "string"},
  "filepath": {"type": "string"},
  "grandparent_details": {
    "type": "object",
    "properties": {
      "filename": { "type": "string" },
      "cmdline": { "type": "string" },
      "filepath": { "type": "string" },
      "local_process_id": { "type": "string" },
      "md5": { "type": "string" },
      "process_graph_id": { "type": "string" },
      "process_id": { "type": "string" },
      "sha256": { "type": "string" },
      "timestamp": { "type": "string", "format": "date-time" },
      "user_graph_id": { "type": "string" },
      "user_id": { "type": "string" },
      "user_name": { "type": "string" }
    }
  },
  "has_script_or_module_ioce": {"type": "boolean"},
  "indicator_id": {"type": "string"},
  "ioc_context": {
    "type": "array",
    "items": {
      "type": "object",
      "properties": {
        "ioc_description": { "type": "string" },
        "ioc_source": { "type": "string" },
        "ioc_type": { "type": "string" },
        "ioc_value": { "type": "string" },
        "md5": { "type": "string" },
        "sha256": { "type": "string" },
        "type": { "type": "string" }
      }
    }
  },
  "ioc_values": {
    "type": "array",
    "items": { "type": "string" }
  },
  "is_synthetic_quarantine_disposition": {"type": "boolean"},
  "local_process_id": {"type": "string"},
  "logon_domain": {"type": "string"},
  "parent_details": {
    "type": "object",
    "properties": {
      "cmdline": { "type": "string" },
      "filename": { "type": "string" },
      "filepath": { "type": "string" },
      "local_process_id": { "type": "string" },
      "md5": { "type": "string" },
      "process_graph_id": { "type": "string" },
      "process_id": { "type": "string" },
      "sha256": { "type": "string" },
      "timestamp": { "type": "string" },
      "user_graph_id": { "type": "string" },
      "user_id": { "type": "string" },
      "user_name": { "type": "string" }
    }
  },
  "pattern_disposition": { "type": "integer", "x-nullable": true},
  "pattern_disposition_description": { "type": "string" },
  "pattern_disposition_details": {
    "type": "object",
    "properties": {
      "blocking_unsupported_or_disabled": { "type": "boolean", "x-nullable": true },
      "bootup_safeguard_enabled": { "type": "boolean", "x-nullable": true },
      "containment_file_system": { "type": "boolean", "x-nullable": true },
      "critical_process_disabled": { "type": "boolean", "x-nullable": true },
      "detect": { "type": "boolean", "x-nullable": true },
      "fs_operation_blocked": { "type": "boolean", "x-nullable": true },
      "handle_operation_downgraded": { "type": "boolean", "x-nullable": true },
      "inddet_mask": { "type": "boolean", "x-nullable": true },
      "indicator": { "type": "boolean", "x-nullable": true },
      "kill_action_failed": { "type": "boolean", "x-nullable": true },
      "kill_parent": { "type": "boolean", "x-nullable": true },
      "kill_process": { "type": "boolean", "x-nullable": true },
      "kill_subprocess": { "type": "boolean", "x-nullable": true },
      "mfa_required": { "type": "boolean", "x-nullable": true },
      "operation_blocked": { "type": "boolean", "x-nullable": true },
      "policy_disabled": { "type": "boolean", "x-nullable": true },
      "prevention_provisioning_enabled": { "type": "boolean", "x-nullable": true },
      "process_blocked": { "type": "boolean", "x-nullable": true },
      "quarantine_file": { "type": "boolean", "x-nullable": true },
      "quarantine_machine": { "type": "boolean", "x-nullable": true },
      "registry_operation_blocked": { "type": "boolean", "x-nullable": true },
      "response_action_already_applied": { "type": "boolean", "x-nullable": true },
      "response_action_failed": { "type": "boolean", "x-nullable": true },
      "response_action_triggered": { "type": "boolean", "x-nullable": true },
      "rooting": { "type": "boolean", "x-nullable": true },
      "sensor_only": { "type": "boolean", "x-nullable": true },
      "suspend_parent": { "type": "boolean", "x-nullable": true },
      "suspend_process": { "type": "boolean", "x-nullable": true }
    },
    "x-nullable": true
  },
  "parent_process_id": { "type": "string" },
  "poly_id": { "type": "string" },
  "process_end_time": { "type": "string"},
  "process_id": { "type": "string" },
  "process_start_time": { "type": "string"},
  "quarantined_files": {
    "type": "array",
    "items": {
      "type": "object",
      "properties": {
        "filename": { "type": "string" },
        "id": { "type": "string" },
        "sha256": { "type": "string" },
        "state": { "type": "string" }
      }
    }
  },
  "sha1": { "type": "string" },
  "sha256": { "type": "string" },
  "tree_id": { "type": "string" },
  "tree_root": { "type": "string" },
  "triggering_process_graph_id": { "type": "string" },
  "user_id": { "type": "string" },
  "user_name": { "type": "string" },
  "device": {
    "type": "object",
    "properties": {
      "agent_load_flags": {
          "type": "string"
      },
      "agent_local_time": {
          "type": "string",
          "format": "date-time"
      },
      "agent_version": {
          "type": "string"
      },
      "bios_manufacturer": {
          "description": "The manufacturer of the device's BIOS",
          "type": "string"
      },
      "bios_version": {
          "description": "Version of the device's BIOS",
          "type": "string"
      },
      "cid": {
          "type": "string"
      },
      "config_id_base": {
          "type": "string"
      },
      "config_id_build": {
          "type": "string"
      },
      "config_id_platform": {
          "type": "string"
      },
      "device_id": {
        "type": "string"
      },
      "external_ip": {
          "type": "string"
      },
      "first_seen": {
          "description": "Timestamp indicating when the device was first seen",
          "type": "string",
          "format": "date-time"
      },
      "groups": {
          "type": "array",
          "items": {
              "type": "string"
          }
      },
      "hostinfo": {
          "type": "object",
          "properties": {
              "active_directory_dn_display": {
                  "type": "array",
                  "items": {
                      "type": "string"
                  }
              },
              "domain": {
                  "type": "string"
              }
          }
      },
      "hostname": {
          "type": "string"
      },
      "id": {
          "type": "string"
      },
      "last_seen": {
          "type": "string",
          "format": "date-time"
      },
      "local_ip": {
          "description": "Local IP address of the device",
          "type": "string"
      },
      "mac_address": {
          "description": "MAC address of the device",
          "type": "string"
      },
      "machine_domain": {
          "description": "Domain name of the device's machine",
          "type": "string"
      },
      "major_version": {
          "type": "string"
      },
      "minor_version": {
          "type": "string"
      },
      "modified_timestamp": {
          "description": "Timestamp indicating when the device information was last modified",
          "type": "string",
          "format": "date-time"
      },
      "os_version": {
          "description": "Operating system version running on the device",
          "type": "string"
      },
      "ou": {
          "description": "Organizational units the device belongs to",
          "type": "array",
          "items": {
              "type": "string"
          }
      },
      "platform_id": {
          "description": "ID of the platform the device is running on",
          "type": "string"
      },
      "platform_name": {
          "description": "Name of the platform the device is running on",
          "type": "string"
      },
      "pod_labels": {"type": "array", "items": {"type": "string"}},
      "tags": {"type": "array", "items": {"type": "string"}},
      "product_type": {
          "description": "Product type identifier for the device",
          "type": "string"
      },
      "product_type_desc": {
          "description": "Description of the product type for the device",
          "type": "string"
      },
      "site_name": {
          "description": "Site name where the device is located",
          "type": "string"
      },
      "status": {
          "description": "Current status of the device (e.g., normal, inactive)",
          "type": "string"
      },
      "system_manufacturer": {
          "description": "manufacturer of the system hardware",
          "type": "string"
      },
      "system_product_name": {
          "description": "product name of the system hardware",
          "type": "string"
      }
    }
  }
}

# detects.Behavior is reached via domain.APIDetectionDocument from the legacy
# /detects/entities/summaries/GET/v1 (GetDetectSummaries) endpoint. The spec types
# rule_instance_version as int32, but the field is an incrementing rule version that
# can arrive on the wire as either a JSON number or a quoted string, which breaks
# deserialization. Map it to encoding/json.Number so both wire forms decode. See
# issue #537.
| .definitions."detects.Behavior".properties.rule_instance_version."x-go-type"={type: "Number", import: {package: "encoding/json"}, hints: {noValidation: true}}

# Add new credential definitions for nested response structure
| .definitions."common.Credentials" = {
    "type": "object",
    "properties": {
        "meta": {
            "$ref": "#/definitions/msa.MetaInfo"
        },
        "resources": {
            "type": "object",
            "properties": {
                "token": {
                    "type": "string"
                }
            },
            "required": ["token"]
        },
        "errors": {
            "type": "array",
            "items": {
                "$ref": "#/definitions/msa.APIError"
            }
        }
    }
}
| .definitions."common.RegistryCredentialsResponse" = {
    "required": [
        "errors",
        "meta",
        "resources"
    ],
    "properties": {
        "errors": {
            "type": "array",
            "items": {
                "$ref": "#/definitions/msa.APIError"
            }
        },
        "meta": {
            "$ref": "#/definitions/msa.MetaInfo"
        },
        "resources": {
            "$ref": "#/definitions/common.Credentials"
        }
    }
}
# The IaC endpoint nests the token one envelope deeper (resources.resources.token),
# so point it at the nested model above.
| .paths."/iac/entities/image-registry-credentials/v1".get.responses."200".schema = {"$ref": "#/definitions/common.RegistryCredentialsResponse"}
| .paths."/iac/entities/image-registry-credentials/v1".get.responses."500".schema = {"$ref": "#/definitions/common.RegistryCredentialsResponse"}

# Ngsiem search metadata are ints but are returned from the API as decimals https://github.com/CrowdStrike/gofalcon/issues/505
| .definitions.".costs".properties.liveCost.format = "double" | .definitions.".costs".properties.liveCost.type = "number"
| .definitions.".costs".properties.liveCostRate.format = "double" | .definitions.".costs".properties.liveCostRate.type = "number"
| .definitions.".costs".properties.staticCost.format = "double" | .definitions.".costs".properties.staticCost.type = "number"
| .definitions.".costs".properties.staticCostRate.format = "double" | .definitions.".costs".properties.staticCostRate.type = "number"

# Prevent unnecessary renaming
| .paths."/snapshots/entities/image-registry-credentials/v1".get.operationId = "GetCredentialsMixin0Mixin60"
| .paths."/falconx/queries/submissions/v1".get.operationId = "QuerySubmissions"
| .paths."/scanner/queries/scans/v1".get.operationId = "QuerySubmissionsMixin0"
| .paths."/quickscanpro/entities/files/v1".post.operationId = "UploadFileMixin0Mixin93"
| .paths."/oauth2/token".post.responses."400".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}
# The 10-20 spec makes client_secret optional, for the new authorization-code (PKCE) flow. Client-credentials
# requests are unchanged, so keep it required: optional would make Oauth2AccessTokenParams.ClientSecret a
# *string and break every caller. An empty ClientSecret is still left out of the request.
| (.paths."/oauth2/token".post.parameters[] | select(.name == "client_secret")).required = true
| .paths."/oauth2/token".post.responses."403".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}
| .paths."/oauth2/token".post.responses."500".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}
| .paths."/oauth2/revoke".post.responses."200".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}
| .paths."/oauth2/revoke".post.responses."400".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}
| .paths."/oauth2/revoke".post.responses."403".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}
| .paths."/oauth2/revoke".post.responses."500".schema = {"$ref": "#/definitions/msa.ReplyMetaOnly"}


# Changes to azure registration models to support the CrowdStrike terraform provider
| .definitions."azure.AzureRegistrationCreateInput".properties.environment += {"x-nullable": true}
| .definitions."azure.AzureRegistrationCreateInput".properties.environment += {"x-omitempty": false}
| .definitions."azure.AzureRegistrationCreateInput".properties.resource_name_prefix += {"x-nullable": true}
| .definitions."azure.AzureRegistrationCreateInput".properties.resource_name_suffix += {"x-nullable": true}

| .definitions."azure.AzureRegistrationUpdateInput".properties.environment += {"x-nullable": true}
| .definitions."azure.AzureRegistrationUpdateInput".properties.environment += {"x-omitempty": false}
| .definitions."azure.AzureRegistrationUpdateInput".properties.resource_name_prefix += {"x-nullable": true}
| .definitions."azure.AzureRegistrationUpdateInput".properties.resource_name_prefix += {"x-omitempty": false}
| .definitions."azure.AzureRegistrationUpdateInput".properties.resource_name_suffix += {"x-nullable": true}
| .definitions."azure.AzureRegistrationUpdateInput".properties.resource_name_suffix += {"x-omitempty": false}

| .definitions."azure.TenantRegistration".properties.cs_infra_region += {"x-nullable": true}
| .definitions."azure.TenantRegistration".properties.cs_infra_subscription_id += {"x-nullable": true}
| .definitions."azure.TenantRegistration".properties.environment += {"x-nullable": true}
| .definitions."azure.TenantRegistration".properties.resource_name_prefix += {"x-nullable": true}
| .definitions."azure.TenantRegistration".properties.resource_name_suffix += {"x-nullable": true}

# Fix SensorUpdateSettingsReqV2.Build field to not have omitempty tag
| .definitions."sensor_update.SettingsReqV2".properties.build += {"x-omitempty": false}

# Fix SvExclusionsUpdateReqV1.IsDescendantProcess field to not have omitempty tag
| .definitions."sv_exclusions.UpdateReqV1".properties.is_descendant_process += {"x-omitempty": false}

# Make fields nullable for cloud security groups (allows empty string to be sent when set)
| .definitions."assetgroupmanager.v1.CreateCloudGroupRequest".properties.description += {"x-nullable": true}
| .definitions."assetgroupmanager.v1.CreateCloudGroupRequest".properties.business_impact += {"x-nullable": true}
| .definitions."assetgroupmanager.v1.CreateCloudGroupRequest".properties.business_unit += {"x-nullable": true}
| .definitions."assetgroupmanager.v1.CreateCloudGroupRequest".properties.environment += {"x-nullable": true}

| .definitions."assetgroupmanager.v1.UpdateCloudGroupMessage".properties.description += {"x-nullable": true}
| .definitions."assetgroupmanager.v1.UpdateCloudGroupMessage".properties.business_impact += {"x-nullable": true}
| .definitions."assetgroupmanager.v1.UpdateCloudGroupMessage".properties.business_unit += {"x-nullable": true}
| .definitions."assetgroupmanager.v1.UpdateCloudGroupMessage".properties.environment += {"x-nullable": true}

# The gateway fronting these cloud-security endpoints returns the error "code" as a JSON number
# (e.g. 403 on a missing-scope response), while the service itself returns arbitrary string codes
# (e.g. "NotFound", "name"), so a plain string field fails to decode the numeric form. StringOrNumber
# (hand-written in pkg/falcon_util/json.go) accepts either token and keeps a string underneath.
| .definitions."assetgroupmanager.v1.Error".properties.code."x-go-type" = {type: "StringOrNumber", import: {package: "github.com/crowdstrike/gofalcon/pkg/falcon_util"}, hints: {noValidation: true}}
| .definitions."accessscopemanager.v1.Error".properties.code."x-go-type" = {type: "StringOrNumber", import: {package: "github.com/crowdstrike/gofalcon/pkg/falcon_util"}, hints: {noValidation: true}}

# 201 is a valid response for POST /policy/entities/sv-exclusions/v1 200 is not.
| .paths."/policy/entities/sv-exclusions/v1".post.responses."201" = .paths."/policy/entities/sv-exclusions/v1".post.responses."200"
| del(.paths."/policy/entities/sv-exclusions/v1".post.responses."200")

# 201 is a valid response for POST /policy/entities/ml-exclusions/v1 200 is not.
| .paths."/policy/entities/ml-exclusions/v1".post.responses."201" = .paths."/policy/entities/ml-exclusions/v1".post.responses."200"
| del(.paths."/policy/entities/ml-exclusions/v1".post.responses."200")

# IT Automation - Allow fields to be nullable
| .definitions."itautomation.ExecutionConfig".properties.enable_os_query += {"x-nullable": true}
| .definitions."itautomation.ExecutionConfig".properties.enable_python_execution += {"x-nullable": true}
| .definitions."itautomation.ExecutionConfig".properties.enable_script_execution += {"x-nullable": true}
| .definitions."itautomation.CreatePolicyRequest".properties.description += {"x-nullable": true}
| .definitions."itautomation.UpdatePolicyRequest".properties.is_enabled += {"x-nullable": true}
| .definitions."itautomation.UpdatePolicyRequest".properties.description += {"x-nullable": true}

# Make severity nullable for common.CreateRuleRequest and common.UpdateRuleRequest (allows sending 0 to reset)
| .definitions."common.CreateRuleRequest".properties.severity += {"x-omitempty": false}
| .definitions."common.UpdateRuleRequest".properties.severity += {"x-omitempty": false}

# Make common.UpdateRuleRequest.alert_info and apimodels.RuleLogic.remediation_info fields nullable and omitempty to support terraform resource crowdstrike_cloud_security_rule
| .definitions."common.UpdateRuleRequest".properties.alert_info += {"x-omitempty": true, "x-nullable": true}
| .definitions."apimodels.RuleLogic".properties.remediation_info += {"x-omitempty": true, "x-nullable": true}

# Add 400 error response to GET /policy/entities/prevention/v1
| .paths."/policy/entities/prevention/v1".get.responses."400" = .paths."/policy/entities/prevention/v1".get.responses."404"
| .paths."/policy/entities/prevention/v1".get.responses."400".description = "Bad Request"

# Make GCP registration fields nullable for dto.CreateGCPRegistrationRequest and dto.UpdateGCPRegistrationRequest
| .definitions."dto.CreateGCPRegistrationRequest".properties.resource_name_prefix += {"x-nullable": true}
| .definitions."dto.CreateGCPRegistrationRequest".properties.resource_name_suffix += {"x-nullable": true}

| .definitions."dto.UpdateGCPRegistrationRequest".properties.log_ingestion_sink_name += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".properties.log_ingestion_subscription_name += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".properties.log_ingestion_topic_id += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".properties.resource_name_prefix += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".properties.resource_name_suffix += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".properties.wif_pool_name += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".properties.wif_provider_name += {"x-nullable": true}
| .definitions."dto.UpdateGCPRegistrationRequest".required = []

# Make the Google Workspace enabled flag nullable, so a false value is sent
| .definitions."dto.WorkspaceRequest".properties.enabled += {"x-nullable": true}

# admission-control-policies fixes
| .definitions."models.UpdatePolicyRequest".properties.is_enabled += {"x-nullable": true}
| .definitions."models.CreatePolicyRequest".required = ["name"]

# Make fields nullable and prevent omitempty for suppressionrules.UpdateSuppressionRuleRequest (allows empty string to be sent when set)
| .definitions."suppressionrules.UpdateSuppressionRuleRequest".properties.suppression_comment += {"x-nullable": true, "x-omitempty": false}
| .definitions."suppressionrules.UpdateSuppressionRuleRequest".properties.description += {"x-nullable": true, "x-omitempty": false}

# Make description nullable for remote_response.UpdatePolicyReqV1
| .definitions."remote_response.UpdatePolicyReqV1".properties.description += {"x-nullable": true}

# Make description nullable for common.UpdateComplianceFrameworkRequest
| .definitions."common.UpdateComplianceFrameworkRequest".properties.description += {"x-nullable": true}

# Make description nullable for common.CreateComplianceFrameworkRequest
| .definitions."common.CreateComplianceFrameworkRequest".properties.description += {"x-nullable": true}

# Make description nullable for common.UpdateComplianceControlRequest
| .definitions."common.UpdateComplianceControlRequest".properties.description += {"x-nullable": true}

# Make description nullable for common.CreateComplianceControlRequest
| .definitions."common.CreateComplianceControlRequest".properties.description += {"x-nullable": true}

# Make description nullable for domain.CIDGroup
| .definitions."domain.CIDGroup".properties.description += {"x-nullable": true}

# Make description nullable for domain.UserGroup
| .definitions."domain.UserGroup".properties.description += {"x-nullable": true}
| .definitions."domain.UserGroup".required = ["name"]

# Make revoked nullable for api.tokenPatchRequestV1 (allows sending false to un-revoke)
| .definitions."api.tokenPatchRequestV1".properties.revoked += {"x-nullable": true}

# Make description nullable for prevention.UpdatePolicyReqV1
| .definitions."prevention.UpdatePolicyReqV1".properties.description += {"x-nullable": true}

# Make use_existing_cloudtrail nullable for rest.AWSAccountPatchExtV1
| .definitions."rest.AWSAccountPatchExtV1".properties.use_existing_cloudtrail += {"x-nullable": true}

# Make ingest_readonly_events nullable for rest.CloudAWSAccountCreateExtV1 and rest.AWSAccountPatchExtV1
# (allows sending false to opt out; an absent value keeps the stored setting on patch)
| .definitions."rest.CloudAWSAccountCreateExtV1".properties.ingest_readonly_events += {"x-nullable": true}
| .definitions."rest.AWSAccountPatchExtV1".properties.ingest_readonly_events += {"x-nullable": true}

# Fix nvaapi.ScanScheduling broken enums (comma-separated strings instead of arrays).
# Renamed from domain.ScanScheduling in the 07-28-2026 spec. days_of_week is also typed
# array[integer] but holds strings, which panics during init() when the enum is unmarshalled.
| .definitions."nvaapi.ScanScheduling".properties.days_of_week = {"type": "array", "description": "The days of the week that scan created will run on", "items": {"type": "string", "enum": ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]}}
| .definitions."nvaapi.ScanScheduling".properties.frequency.enum = ["not_scheduled", "daily", "weekly", "monthly", "one-time"]
| .definitions."nvaapi.ScanScheduling".properties.occurrence.enum = ["first", "second", "third", "fourth", "last"]

# itautomation.RerunTaskExecutionRequest.run_types is an array whose enum lists the
# permitted item values rather than permitted arrays. go-swagger reads that as [][]string
# and panics during init(). Move the enum onto items, which is what it means.
| .definitions."itautomation.RerunTaskExecutionRequest".properties.run_types = {"type": "array", "description": "Types of reruns to combine with OR logic. Cannot be used with run_type. Example: ['failed', 'offline']", "items": {"type": "string", "enum": ["hosts", "failed", "offline", "target", "completed", "canceled", "expired"]}}

# Make enable_content_inspection optional (not required by the API)
| .definitions."policymanager.PolicyProperties".required = ["classifications"]

# Make policymanager.PolicyProperties bool fields nullable (allows sending false via PATCH API)
| .definitions."policymanager.PolicyProperties".properties.block_all_data_access += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.be_paste_clipboard_over_size_behaviour_block += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.be_splash_enabled += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.enable_clipboard_inspection += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.enable_content_inspection += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.enable_context_inspection += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.enable_end_user_notifications_unsupported_browser += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.enable_network_inspection += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.euj_require_additional_details += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.evidence_download_enabled += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.evidence_duplication_enabled_default += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.evidence_encrypted_enabled += {"x-nullable": true}
| .definitions."policymanager.PolicyProperties".properties.similarity_detection += {"x-nullable": true}

# Make precedence optional and nullable for data protection policy create and update (0 is a valid value)
| .definitions."policymanager.ExternalPolicyPatch".required = ["id", "is_enabled", "policy_properties"]
| .definitions."policymanager.ExternalPolicyPatch".properties.precedence += {"x-nullable": true}
| .definitions."policymanager.ExternalPolicyPost".required = ["description", "name"]
| .definitions."policymanager.ExternalPolicyPost".properties.precedence += {"x-nullable": true}

# Make detection_json optional for IOA exclusion create/update requests (API does not require it)
| .definitions."ioa_exclusions.IoaExclusionCreateReqV1".required = ["cl_regex", "description", "groups", "ifn_regex", "name", "pattern_id", "pattern_name"]
| .definitions."ioa_exclusions.IoaExclusionUpdateReqV1".required = ["cl_regex", "description", "groups", "id", "ifn_regex", "name", "pattern_id", "pattern_name"]

# Restore domain.Request fields that were dropped from the spec.
# v0.19.0 generated data, json, params, and x-www-form-urlencoded; the current spec only exposes description.
| .definitions."domain.Request" = {
    "properties": {
      "data": {"type": "string"},
      "json": {"$ref": "#/definitions/domain.Request.json"},
      "params": {"$ref": "#/definitions/domain.Params"},
      "x-www-form-urlencoded": {"type": "object"}
    }
  }

# The serverless SARIF combined endpoint (GET /lambdas/combined/vulnerabilities/sarif/v1)
# returns "resources" as a single SARIF object ({$schema, version, runs}), but the spec
# declares it as an array. Correct it to a single object so the generated model can decode
# a real response (an array type fails to unmarshal the object the API returns).
| .definitions."vulnerabilities.VulnerabilityEntitySARIFResponse".properties.resources = {"$ref": "#/definitions/models.VulnerabilitySARIF"}

# insights.External models a single insight value as flat primitive siblings (booleanValue,
# dateValue, integerValue, stringValue, stringListValue), only one of which is populated per
# record. The default codegen loses data: a value-typed "booleanValue,omitempty" drops a real
# false, omitempty is a no-op on the strfmt.DateTime struct so an unset dateValue marshals as
# "0001-01-01T00:00:00.000Z", and an array without omitempty emits nil as null on every record.
# Make the scalars nullable (pointers: nil when absent, zero preserved when set) and give the
# array omitempty, so an absent value is omitted rather than corrupted.
| .definitions."insights.External".properties.booleanValue    += {"x-nullable": true}
| .definitions."insights.External".properties.dateValue       += {"x-nullable": true}
| .definitions."insights.External".properties.integerValue    += {"x-nullable": true}
| .definitions."insights.External".properties.stringValue      += {"x-nullable": true}
| .definitions."insights.External".properties.stringListValue += {"x-omitempty": true}

# The ML (machine-learning) exclusions v2 operations declare an empty {} 200 response
# schema, so go-swagger falls back to msa.ReplyMetaOnly and silently drops every resource
# the API returns. The record shape matches the existing v1 definitions, so point the 200
# schemas at the same $refs the ML v1 operations already use (query/delete -> IDs,
# get/create/update -> full records). Runs before the msaspec.* -> msa.* rename walk, so
# msaspec.QueryResponse here matches how the IOA v2 search 200 is declared in the raw spec.
| .paths."/exclusions/queries/exclusions/v2"."get"."responses"."200"."schema"    = {"$ref": "#/definitions/msaspec.QueryResponse"}
| .paths."/exclusions/entities/exclusions/v2"."get"."responses"."200"."schema"   = {"$ref": "#/definitions/exclusions.RespV1"}
| .paths."/exclusions/entities/exclusions/v2"."post"."responses"."200"."schema"  = {"$ref": "#/definitions/exclusions.RespV1"}
| .paths."/exclusions/entities/exclusions/v2"."patch"."responses"."200"."schema" = {"$ref": "#/definitions/exclusions.RespV1"}
| .paths."/exclusions/entities/exclusions/v2"."delete"."responses"."200"."schema"= {"$ref": "#/definitions/msaspec.QueryResponse"}

# 201 is a valid response for POST /exclusions/entities/exclusions/v2, 200 is not. The live API
# answers a create with 201 Created, so the generated reader treats every success as an unknown
# status and returns an error. Must run after the 200 schema fix above so the copied response
# carries the exclusions.RespV1 schema and not an empty body.
| .paths."/exclusions/entities/exclusions/v2".post.responses."201" = .paths."/exclusions/entities/exclusions/v2".post.responses."200"
| del(.paths."/exclusions/entities/exclusions/v2".post.responses."200")

# The ML (machine-learning) exclusions v2 create/update request bodies accept applied_globally
# and is_descendant_process, but the spec omits both from the request definitions. Add them as
# optional booleans (verified accepted on live create/update) so callers can set them, matching
# the shapes already used by sv_exclusions.UpdateReqV1.is_descendant_process and
# api.CertBasedExclusionCreateReqV1.applied_globally.
| .definitions."domain.ExclusionCreateReqV2".properties.applied_globally = {"type": "boolean"}
| .definitions."domain.ExclusionCreateReqV2".properties.is_descendant_process = {"type": "boolean"}
| .definitions."domain.ExclusionUpdateReqV2".properties.applied_globally = {"type": "boolean"}
| .definitions."domain.ExclusionUpdateReqV2".properties.is_descendant_process = {"type": "boolean"}

# The ML (machine-learning) exclusions v2 response record (exclusions.ExclusionV1, the element
# type of exclusions.RespV1.resources) declares "groups" as an array of host_groups.HostGroupV1
# objects, but the live API returns an array of host-group ID strings. Decoding any real exclusion
# that has host groups fails with "cannot unmarshal string into ... HostGroupsHostGroupV1". The
# request models domain.ExclusionCreateReqV2/UpdateReqV2 already type groups as []string, so the
# response record is the outlier. Override it to an array of strings. The spec also omits
# is_descendant_process from this response record even though the live API returns it as a boolean,
# so go-swagger silently drops it; add it as an optional boolean (verified present on live get).
| .definitions."exclusions.ExclusionV1".properties.groups = {"type": "array", "items": {"type": "string"}}
| .definitions."exclusions.ExclusionV1".properties.is_descendant_process = {"type": "boolean"}

# --- SaaS Security (Falcon Shield) array-of-object fixes ---
# The spec types several SaaS Security record fields as arrays of strings, but
# the live API returns arrays of objects. go-swagger generates []*string for
# them, so decoding any real response panics with
# "cannot unmarshal object into Go struct field ... of type string".
# Retype each to an array of objects matching the live response shape (verified
# live 2026-07-21). Objects are defined inline so go-swagger emits nested typed
# structs; additionalProperties:true tolerates fields not modeled here.
#
# Device_GetDeviceInventory.reporters: which integrations reported the device.
| .definitions."Device_GetDeviceInventory".properties.reporters = {
    "type": "array",
    "items": {
      "type": "object",
      "properties": {
        "integration_id": {"type": "string", "x-nullable": true},
        "alias": {"type": "string", "x-nullable": true},
        "title": {"type": "string", "x-nullable": true}
      }
    }
  }
# Device_GetDeviceInventory.reported_apps: apps observed on the device. Shape is
# heterogeneous (Falcon adds score/vulnerabilities; other integrations add
# fields), so only app_name is modeled and additionalProperties is allowed.
| .definitions."Device_GetDeviceInventory".properties.reported_apps = {
    "type": "array",
    "x-nullable": true,
    "items": {
      "type": "object",
      "additionalProperties": true,
      "properties": {
        "app_name": {"type": "string", "x-nullable": true}
      }
    }
  }
# App_AppInventory.scopes: OAuth/permission scopes granted to the app.
| .definitions."App_AppInventory".properties.scopes = {
    "type": "array",
    "items": {
      "type": "object",
      "properties": {
        "name": {"type": "string", "x-nullable": true},
        "access_level": {"type": "string", "x-nullable": true},
        "is_read": {"type": "boolean", "x-nullable": true},
        "is_write": {"type": "boolean", "x-nullable": true}
      }
    }
  }
# AppUsers_AppInventoryUsers.users: users associated with the app.
| .definitions."AppUsers_AppInventoryUsers".properties.users = {
    "type": "array",
    "items": {
      "type": "object",
      "properties": {
        "username": {"type": "string", "x-nullable": true},
        "permission_grant_id": {"type": "string", "x-nullable": true}
      }
    }
  }

# IOA (domain.SsIoaExclusionsV2) and certificate-based (api.CertBasedExclusionV1) exclusion RESPONSE
# records carry applied_globally/comment/description on some records and omit them on others (verified
# live: IOA applied_globally was false on some records and absent on others). With go-swagger's default
# omitempty on these value-typed fields, a typed decode-then-reencode cannot reproduce that shape — it
# drops false and "" — so a typed round-trip loses data the raw API sent. Make them nullable (*bool/*string)
# so present values (including false/"") serialize and absent values stay nil, faithfully reproducing the
# live present/absent-per-record pattern. Narrow to only the fields proven dropped; the other response
# fields are always sent and must stay non-optional.
| .definitions."domain.SsIoaExclusionsV2".properties.applied_globally += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.comment          += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.description       += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.applied_globally  += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.comment           += {"x-nullable": true}

# Exhaustive fidelity fix for the four exclusion RESPONSE record models: every OPTIONAL
# (non-required) value field is made nullable. go-swagger tags optional value fields with
# omitempty, so a typed decode-then-reencode drops any field the live API sent present-as-zero
# (false / "" / a zero timestamp) and can emit a zero value for one the API omitted. The live
# API sends these optional fields on some records and omits them on others, so a faithful 1:1
# round-trip (the tool returns raw-API-equivalent records) requires pointers: present values —
# including false/"" — serialize, absent values stay nil. This generalizes the earlier
# applied_globally/comment/description fix (#686) to the whole class so no optional field is
# silently dropped. Required fields already generate as non-omitempty pointers and are left as-is;
# arrays and object refs are already nil-able and are left as-is.
| .definitions."exclusions.ExclusionV1".properties.is_descendant_process    += {"x-nullable": true}
| .definitions."sv_exclusions.SVExclusionV1".properties.is_descendant_process += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.cl_regex               += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.created_by             += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.created_on             += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.detection_json         += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.grandparent_cl_regex   += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.grandparent_ifn_regex  += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.ifn_regex              += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.last_modified          += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.modified_by            += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.name                   += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.parent_cl_regex        += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.parent_ifn_regex       += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.pattern_id             += {"x-nullable": true}
| .definitions."domain.SsIoaExclusionsV2".properties.pattern_name           += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.created_by             += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.created_on             += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.description            += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.modified_by            += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.modified_on            += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.name                   += {"x-nullable": true}
| .definitions."api.CertBasedExclusionV1".properties.status                 += {"x-nullable": true}
# IOA host_groups is the one optional ARRAY that needs omitempty rather than nullable: the live
# API sends it populated on scoped exclusions and OMITS it entirely on globally-applied ones (never
# as [] or null). Without omitempty go-swagger emits "host_groups":null for the omit case, adding a
# key the raw body never had. x-omitempty makes a nil slice omit, reproducing absent-vs-populated
# exactly. (ML/SV groups and excluded_from, and CB children_cids/host_groups, are always present in
# the live body — populated or [] — so they already round-trip and are left unchanged.)
| .definitions."domain.SsIoaExclusionsV2".properties.host_groups += {"x-omitempty": true}

# Network containment allowlist rules (ContainmentAllowlistRules, /customers/{entities,queries}/
# containment-allowlist-rules/v1). The spec disagrees with the live API (verified against us-2) in
# ways that break the generated client outright, so the fixes below are needed, not cosmetic.
#
# Rule IDs are composites derived from the rule body, not opaque tokens: "<context>|<rule>" for
# ip_range and fqdn rules (e.g. "containment|203.0.113.0/24"), and "<context>|dns|<rule>" for
# ip_dns rules (e.g. "containment|dns|192.0.2.53"). That is why ids cannot be csv-encoded and why
# PATCH cannot change `rule`.
#
# 1. POST answers 201, not 200. The spec declares only 200, so the generated reader falls through
#    to runtime.NewAPIError("unknown error", ...) on every SUCCESSFUL create and throws away the
#    created rule. Retag the success response as 201.
| .paths."/customers/entities/containment-allowlist-rules/v1".post.responses."201" =
    .paths."/customers/entities/containment-allowlist-rules/v1".post.responses."200"
| del(.paths."/customers/entities/containment-allowlist-rules/v1".post.responses."200")
| .paths."/customers/entities/containment-allowlist-rules/v1".post.responses."201".description = "Created"
#
# 2. `ids` is a repeated query param, not a csv one. GET with ids=a,b returns 500; ids=a&ids=b
#    returns both rules. Composite IDs make csv ambiguous anyway.
| .paths."/customers/entities/containment-allowlist-rules/v1".get.parameters |=
    map(if .name == "ids" then
          .collectionFormat = "multi"
          | .description = "Containment allowlist rule ID as returned by the query endpoint: <context>|<rule>, or <context>|dns|<rule> for ip_dns rules. Repeat the parameter for multiple IDs; comma-separated IDs are rejected with a 500."
        else . end)
#
# 3. DELETE declares `ids` as a single optional string. The API takes the same repeated array form
#    as GET (ids=a,b returns 500; ids=a&ids=b deletes both), so a single string cannot delete more
#    than one rule. `required` is also set: a DELETE with no ids at all answers 200 and it is not
#    established whether that is a no-op or a delete-all, so the client must never be able to send
#    an unscoped delete.
| .paths."/customers/entities/containment-allowlist-rules/v1".delete.parameters |=
    map(if .name == "ids" then
          {"type": "array",
           "items": {"type": "string"},
           "collectionFormat": "multi",
           "description": "Containment allowlist rule ID as returned by the query endpoint: <context>|<rule>, or <context>|dns|<rule> for ip_dns rules. Repeat the parameter for multiple IDs; comma-separated IDs are rejected with a 500.",
           "name": "ids",
           "in": "query",
           "required": true}
        else . end)
#
# 4. Undeclared error statuses. The spec declares only 403/429/500, but validation and conflict
#    failures come back on codes go-swagger therefore has no case for, so the caller gets
#    "unknown error" instead of the message. All of these carry a {meta, errors:[{code,message}]}
#    body, which is exactly msa.ReplyMetaOnly. Observed:
#      POST   400 "At least one rule is required" / "invalid context given: x" /
#                 "invalid rule type provided" / "invalid FQDN provided: x" /
#                 "invalid IP / CIDR address provided: x" / FQDN-without-a-DNS-rule
#             409 "Rule containment|203.0.113.0/24 already exists"
#      PATCH  400 "ID is required"
#             416 "some rules not found" (yes, 416, with an inner errors[0].code of 400)
#      DELETE 400 "By deleting the last DNS rule type, all FQDN containment rules would be
#                 disabled..." (see the ip_dns/fqdn ordering constraint below)
#             404 "Rule containment|198.51.100.99 does not exist"
| .paths."/customers/entities/containment-allowlist-rules/v1".post.responses."400" =
    {"description": "Bad Request", "schema": {"$ref": "#/definitions/msa.ReplyMetaOnly"}}
| .paths."/customers/entities/containment-allowlist-rules/v1".post.responses."409" =
    {"description": "Conflict: a rule with this context and rule value already exists", "schema": {"$ref": "#/definitions/msa.ReplyMetaOnly"}}
| .paths."/customers/entities/containment-allowlist-rules/v1".patch.responses."400" =
    {"description": "Bad Request", "schema": {"$ref": "#/definitions/msa.ReplyMetaOnly"}}
| .paths."/customers/entities/containment-allowlist-rules/v1".patch.responses."416" =
    {"description": "Requested Range Not Satisfiable: one or more of the submitted rule IDs do not exist", "schema": {"$ref": "#/definitions/msa.ReplyMetaOnly"}}
| .paths."/customers/entities/containment-allowlist-rules/v1".delete.responses."400" =
    {"description": "Bad Request: deleting these rules would leave FQDN rules without a DNS rule", "schema": {"$ref": "#/definitions/msa.ReplyMetaOnly"}}
| .paths."/customers/entities/containment-allowlist-rules/v1".delete.responses."404" =
    {"description": "Not Found: no rule with the given ID", "schema": {"$ref": "#/definitions/msa.ReplyMetaOnly"}}
#
# 5. Document the behaviour a caller cannot guess from the types. `context` and `type` are typed as
#    free-form strings but the API enforces a closed set. They are left as strings rather than
#    enums so that a value added server-side does not hard-fail client-side validation; the
#    accepted values are documented on the fields instead.
| .paths."/customers/entities/containment-allowlist-rules/v1".get.summary = "Get network containment allowlist rules for the specified IDs. An ID that does not exist is not an error: the call answers 200 with a null resources array. A malformed ID (one that is not a <context>|<rule> composite) answers 500."
| .paths."/customers/entities/containment-allowlist-rules/v1".patch.summary = "Update network containment allowlist rules. Each rule must carry its id, which is otherwise optional on this model. Only label and options are mutable: a changed rule value is silently ignored and the stored rule is returned unchanged. Each update also resets created_on to the update time and blanks created_by."
| .paths."/customers/entities/containment-allowlist-rules/v1".delete.summary = "Delete network containment allowlist rules by ID. The last remaining ip_dns rule cannot be deleted while any fqdn rule exists; that request is rejected with a 400."
| .definitions."ipwhitelistinteractor.AllowlistRule".properties.id.description = "Rule ID assigned by the API, a composite of the rule body: <context>|<rule> for ip_range and fqdn rules (for example containment|203.0.113.0/24), or <context>|dns|<rule> for ip_dns rules (for example containment|dns|192.0.2.53). Ignored on create, required on update."
| .definitions."ipwhitelistinteractor.AllowlistRule".properties.context.description = "Allowlist context. The only value the API accepts is containment; anything else is rejected with 400 'invalid context given'."
| .definitions."ipwhitelistinteractor.AllowlistRule".properties.type.description = "Rule type: ip_range (a single IP, or an IPv4/IPv6 CIDR block), fqdn (a domain contained hosts may reach), or ip_dns (a DNS server contained hosts may resolve against). fqdn rules depend on ip_dns rules: creating one with no ip_dns rule present is rejected with 400, though both may be created in the same request, and deleting the last ip_dns rule while any fqdn rule remains is likewise rejected."
| .definitions."ipwhitelistinteractor.AllowlistRule".properties.rule.description = "The allowlisted value: an IP or CIDR block for ip_range, a domain for fqdn, a DNS server IP for ip_dns. Immutable, since it forms part of the rule ID."
| .definitions."ipwhitelistinteractor.AllowlistRule".properties.created_by.description = "UUID of the user who created the rule. Returned empty by update."
| .definitions."ipwhitelistinteractor.RuleOption".properties.allow_subdomain.description = "For fqdn rules, also allow one level of subdomains beyond the given domain (example.com allows mail.example.com but not my.maps.example.com). Returned as false on other rule types, where it has no effect."

# The cloud security compliance posture summaries take `ids` as a repeated query param, not a csv one.
# GET with ids=a,b answers 404 "not found", even for IDs that exist; ids=a&ids=b returns both summaries.
# A single ID works both ways (https://github.com/CrowdStrike/gofalcon/issues/800).
| .paths."/cloud-security-compliance/entities/framework-posture-summaries/v1".get.parameters |=
    map(if .name == "ids" then .collectionFormat = "multi" else . end)
| .paths."/cloud-security-compliance/entities/rule-posture-summaries/v1".get.parameters |=
    map(if .name == "ids" then .collectionFormat = "multi" else . end)

# Fix the ML exclusion update body model. The spec maps PATCH /policy/entities/ml-exclusions/v1
# to sv_exclusions.UpdateReqV1 (the sensor-visibility model), which lacks excluded_from and so
# makes it impossible to change which ML modes (e.g. "blocking") an exclusion applies to. The
# matching create op (createMLExclusionsV1) correctly uses exclusions.CreateReqV1, which carries
# excluded_from; only the update op is misrouted. Define an ML-specific update model that mirrors
# the create model plus the required id, and repoint the update body at it.
| .definitions."ml_exclusions.UpdateReqV1" = {
    "required": ["id"],
    "properties": {
      "id": {"type": "string", "description": "ID of the ML exclusion to update."},
      "excluded_from": {"type": "array", "items": {"type": "string"}, "description": "ML modes the exclusion applies to, e.g. blocking or extraction."},
      "groups": {"type": "array", "items": {"type": "string"}, "description": "Host group IDs the exclusion is assigned to."},
      "value": {"type": "string", "description": "Glob pattern the exclusion matches."},
      "comment": {"type": "string", "description": "Audit-log comment for the update."}
    }
  }
| .paths."/policy/entities/ml-exclusions/v1".patch.parameters =
    [ .paths."/policy/entities/ml-exclusions/v1".patch.parameters[]
      | if .in == "body" then .schema."$ref" = "#/definitions/ml_exclusions.UpdateReqV1" else . end ]
# The 2026-10-20 spec lists sensor update stage's empty value as the two-character string `""` instead
# of an empty string. The API sends an empty string, so restore it.
| .definitions."sensor_update.SettingsRespV2".properties.stage.enum |= map(if . == "\"\"" then "" else . end)
# The 10-20 spec adds GET /.well-known/oauth-authorization-server, the RFC 8414 metadata for the new
# authorization-code (PKCE) flow, with a tag and operationId generated from its path (".well-known",
# "GET.well-knownoauth-authorization-server") and no response schema, so generated clients discard the body.
# Group it with the other OAuth2 operations, name it to match, and declare the metadata the API returns.
| .definitions."oauth2.AuthorizationServerMetadata" = {
    "type": "object",
    "required": ["issuer", "response_types_supported"],
    "properties": {
      "issuer": {"type": "string"},
      "authorization_endpoint": {"type": "string"},
      "token_endpoint": {"type": "string"},
      "response_types_supported": {"type": "array", "items": {"type": "string"}},
      "grant_types_supported": {"type": "array", "items": {"type": "string"}},
      "token_endpoint_auth_methods_supported": {"type": "array", "items": {"type": "string"}},
      "code_challenge_methods_supported": {"type": "array", "items": {"type": "string"}},
      "client_id_metadata_document_supported": {"type": "boolean"}
    }
  }
| .paths."/.well-known/oauth-authorization-server".get |= (
    .tags = ["oauth2"]
    | .operationId = "oauth2AuthorizationServerMetadata"
    | .responses."200".schema = {"$ref": "#/definitions/oauth2.AuthorizationServerMetadata"}
  )
# The IaC detection rule (".rule", GET /iac/combined/detections/v1) and the Seraphic Enterprise
# Browser rule ("Rule") both generate models.Rule. The browser rule won, so detections lost
# RuleUUID and the other rule fields, and decoding fails on the integer severity. Give the IaC
# rule its own name.
| if .definitions | has(".rule") then
    .definitions."models.APIDetectionRule" = .definitions.".rule"
    | .definitions."models.APIDetectionResponse".properties.rule."$ref" = "#/definitions/models.APIDetectionRule"
    | del(.definitions.".rule")
  else . end
# An array whose enum lists the permitted item values rather than permitted arrays: go-swagger reads
# the values as [][]string and panics during init(), so importing gofalcon crashes the program.
# patchdeployerapi.HostDeployment's error_categories and error_stages do this in the 12-07-2026 spec.
# Move each such enum onto items, which is what it means.
| .definitions |= map_values(
    if (.properties | type) == "object" then
      .properties |= map_values(
        if .type == "array" and has("enum") and (.items | type) == "object" and (.items | has("enum") | not)
        then .items.enum = .enum | del(.enum) else . end)
    else . end)

# The MSSP children lookups (GET /mssp/entities/children/v1 and POST /mssp/entities/children/GET/v2) return
# errors, meta and resources at the top level, with one error per CID that is not a child. The spec instead
# nests errors and meta under a MsaReplyMetaOnly property the API never sends, so the per-CID errors of a
# 207 were dropped. Model the body as it is sent, as for the other MSSP entities responses.
| .definitions."domain.ChildrenResponseV1" = {
    "required": ["meta", "resources"],
    "properties": {
        "errors": {"type": "array", "items": {"$ref": "#/definitions/msa.APIError"}},
        "meta": {"$ref": "#/definitions/msa.MetaInfo"},
        "resources": {"type": "array", "items": {"$ref": "#/definitions/domain.ChildLink"}}
    }
}
# GetChildrenV2 answers 404 when none of the requested CIDs is a child, with the same per-CID errors as the
# 207 (https://github.com/CrowdStrike/gofalcon/issues/801). The spec has no 404, so the reader returned a
# bare runtime.APIError and dropped them. Declare it with the errors and meta body and the headers of the
# 403, so the error carries them in its payload.
| .paths."/mssp/entities/children/GET/v2".post.responses."404" = .paths."/mssp/entities/children/GET/v2".post.responses."403" +
    {"description": "Not Found: none of the requested CIDs is a child of this CID", "schema": {"$ref": "#/definitions/msaspec.ResponseFields"}}

# RTRAuditSessions (GET /real-time-response-audit/combined/sessions/v1) pages by an opaque token: its
# meta.pagination is {count, expires_at, next, total}, and the next page is requested by passing next as
# offset (an integer offset is rejected). The spec types it as the shared msa.Paging {limit, offset, total},
# so the token was dropped and the audit log could not be paged past the first response. Give the session
# response its own meta with that pagination; RTR-ListSessions, which shares the response, sends none.
| .definitions."domain.SessionPaging" = {
    "properties": {
        "count": {"description": "Number of sessions in this page", "type": "integer", "format": "int32"},
        "expires_at": {"description": "When the next token expires, in nanoseconds since the epoch", "type": "integer", "format": "int64"},
        "next": {"description": "Token for the next page; pass it as offset to get that page", "type": "string"},
        "total": {"description": "Total number of sessions matching the filter", "type": "integer", "format": "int64"}
    }
}
| .definitions."domain.SessionMetaInfo" = (.definitions."msa.MetaInfo"
    | .properties.pagination = {"$ref": "#/definitions/domain.SessionPaging"})
| .definitions."domain.SessionResponseWrapper".properties.meta = {"$ref": "#/definitions/domain.SessionMetaInfo"}

# The device details lookups (GET and POST /devices/entities/devices/v2) answer 400 when a requested ID is
# malformed ("invalid device id [x]") and 404 when a well-formed ID has no host ("No matching device found for
# ID x"), with one error per such ID and the hosts that were found in resources. The spec has neither, so the
# readers returned a bare runtime.APIError and dropped the body. Declare both with the body of the 200 and the
# headers of the 403, so the error carries the messages and the hosts that were found.
| reduce ("get", "post") as $m (.;
    .paths."/devices/entities/devices/v2"[$m].responses as $r
    | .paths."/devices/entities/devices/v2"[$m].responses += {
        "400": ($r."403" + {"description": "Bad Request: a requested device ID is malformed", "schema": $r."200".schema}),
        "404": ($r."403" + {"description": "Not Found: a requested device ID has no host", "schema": $r."200".schema})
    })

# Some paths (the Continuous Identity ones, /continuous-identity/* and /v1/*, since the 12-18-2026 spec) $ref
# #/parameters/* and #/responses/* entries that the spec doesn't define, so go-swagger can't generate from it
# (https://github.com/CrowdStrike/gofalcon/issues/796). Leave out every path with such a ref. Ref segments are
# URL-decoded before the lookup, since some refs are written as e.g. map%5Bstring%5D. Also leave out all of
# /continuous-identity/* until its spec is complete, so the few paths in it that do resolve don't ship on their own.
# /third-party-iocs/* is untagged, so it has no package to go in yet. None of them are in gofalcon yet: leave them
# out, with the definitions only they use or that point at a definition that doesn't exist.
| def def_refs: [.. | objects | ."$ref"? | strings | select(startswith("#/definitions/")) | ltrimstr("#/definitions/")] | unique;
  def reach($defs): {seen: {}, todo: .}
    | until(.todo == [];
        .todo[0] as $n | .todo |= .[1:]
        | if .seen[$n] or ($defs[$n] == null) then . else .seen[$n] = true | .todo += ($defs[$n] | def_refs) end)
    | .seen | keys;
  def urldecode: gsub("%(?<h>[0-9A-Fa-f]{2})";
    .h | ascii_downcase | explode | map(if . >= 97 then . - 87 else . - 48 end) | [.[0] * 16 + .[1]] | implode);
  . as $root
  | def dangling: any(.. | objects | ."$ref"? | strings | select(test("^#/(parameters|responses)/"));
      (ltrimstr("#/") | split("/") | map(urldecode)) as $k | ($root | getpath($k)) == null);
  def left_out: (.key | test("^/(continuous-identity|third-party-iocs)/")) or (.value | dangling);
  .definitions as $defs
  | (.paths | with_entries(select(left_out))) as $left_out
  | (.paths | with_entries(select(left_out | not))) as $kept
  | ($kept | def_refs | reach($defs)) as $needed
  | (($left_out | def_refs | reach($defs)) - $needed) as $only_left_out
  | ([$defs | to_entries[] | select((.value | def_refs) - ($defs | keys) != []) | .key] - $needed) as $broken
  | (reduce range(0; 10) as $_ ($only_left_out + $broken | unique;
      . as $gone | . + [$defs | to_entries[] | select(((.value | def_refs) - $gone) != (.value | def_refs)) | .key] - $needed | unique)) as $remove
  | .paths = $kept
  | .definitions |= with_entries(select(.key as $k | $remove | index($k) | not))
