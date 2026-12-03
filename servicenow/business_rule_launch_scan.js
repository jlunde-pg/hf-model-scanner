// Business Rule on u_hf_model_scan
//   When: after, Insert (check "Async" under Advanced), Condition: u_state is queued
// Calls the AWS launcher Lambda, which starts one Fargate scan task.
//
// System properties required (System Properties > All, or sys_properties.list):
//   hf_scanner.launcher_url    String     the API Gateway URL from `terraform output launcher_url` (ends in /scan)
//   hf_scanner.launcher_token  Password2  the shared bearer token

(function executeRule(current, previous /*null when async*/) {
    var url = gs.getProperty('hf_scanner.launcher_url');
    var token = new GlideEncrypter().decrypt(gs.getProperty('hf_scanner.launcher_token'));

    var req = new sn_ws.RESTMessageV2();
    req.setEndpoint(url);
    req.setHttpMethod('POST');
    req.setHttpTimeout(20000);
    req.setRequestHeader('Content-Type', 'application/json');
    req.setRequestHeader('Authorization', 'Bearer ' + token);
    req.setRequestBody(JSON.stringify({
        scan_record_id: current.getUniqueValue(),
        repo_id: current.getValue('u_repo_id')
    }));

    try {
        var resp = req.execute();
        var status = resp.getStatusCode();
        var body = resp.getBody();
        if (status == 202) {
            current.setValue('u_task_arn', JSON.parse(body).task_arn);
        } else {
            current.setValue('u_state', 'error');
            current.setValue('u_findings', 'Launcher returned HTTP ' + status + ': ' + String(body).substring(0, 300));
        }
    } catch (e) {
        current.setValue('u_state', 'error');
        current.setValue('u_findings', 'Launcher call failed: ' + String(e.message).substring(0, 300));
    }
    current.update();
})(current, previous);
