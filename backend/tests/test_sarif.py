from app.sarif import build_sarif

def test_sarif_export_contains_rule_location_and_fingerprint():
    payload = build_sarif('payments-api', 7, [{'scanner':'semgrep','findings':[{
        'id':'fingerprint-1','rule_id':'python.sql-injection','title':'SQL injection','description':'Unsafe query',
        'severity':'HIGH','category':'SAST','file_path':'src/db.py','line':42
    }]}])
    assert payload['version'] == '2.1.0'
    result = payload['runs'][0]['results'][0]
    assert result['ruleId'] == 'python.sql-injection'
    assert result['locations'][0]['physicalLocation']['region']['startLine'] == 42
    assert result['partialFingerprints']['sentinel/v1'] == 'fingerprint-1'
