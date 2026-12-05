import unittest
from lfs_pointer_check import check_batch_response_data

OID = 'a'*64

def response(**obj):
    return {'objects':[{'oid':OID,'size':1,**obj}]}

def codes(data, request=None):
    return [f.code for f in check_batch_response_data(data, request)]

def action(**values):
    return {'download': {'href':'https://example.invalid', **values}}

class ResponseTests(unittest.TestCase):
    def test_batch_response_documented_download_and_per_object_404(self):
        for obj in [dict(actions=action(expires_at='2016-11-10T15:29:07Z')), dict(error={'code':404,'message':'missing'})]:
            self.assertEqual(codes({'objects':[{'oid':'1111111','size':1,**obj}]}), ['non-sha256-oid'])
    def test_batch_response_top_level_error_and_mixed_body(self):
        self.assertEqual(codes({'message':'err','request_id':'id','documentation_url':'url'}, {'operation':'download','objects':[]}), [])
        for data, code in [({'message':'err','objects':[]},'mixed-error-and-objects'), ({},'missing-body'), ({'message':'err','x':1},'unexpected-error-key'), ([], 'not-object')]:
            self.assertIn(code, codes(data))
    def test_batch_response_object_error_and_actions_structure(self):
        for n in (404,409,410,422):
            self.assertEqual(codes(response(error={'code':n,'message':'x'})), [])
        cases = [(dict(error={'code':500,'message':'x'}),'invalid-error-code'), (dict(error={'code':True,'message':'x'}),'invalid-error-code'), (dict(error={'code':404}),'invalid-error-message'), (dict(error={},actions={}),'both-error-and-actions'), (dict(actions={}),'invalid-actions'), (dict(actions={'other':{}}),'unknown-action'), (dict(actions={'download':{},'upload':{}}),'mixed-actions'), (dict(actions={'verify':{}}),'verify-without-upload'), (dict(authenticated='yes'),'invalid-authenticated')]
        for obj, code in cases:
            self.assertIn(code, codes(response(**obj)))
        self.assertEqual(codes({'objects':[]}), [])
    def test_batch_response_action_href_header_and_expiry_rules(self):
        for a, code in [({'download':{}},'invalid-href'), (action(href='x\n'),'invalid-href'), (action(header=None),'invalid-header'), (action(header={'x':'\n'}),'invalid-header')]:
            self.assertIn(code, codes(response(actions=a)))
        for header in ({}, {'X-Empty':''}):
            self.assertEqual(codes(response(actions=action(header=header))), [])
        for value, expected in [(-2147483647,['expired-action']),(-1,['expired-action']),(0,[]),(2147483647,[]),(2147483648,['invalid-expires-in']),(-2147483648,['invalid-expires-in']),(True,['invalid-expires-in'])]:
            self.assertEqual(codes(response(actions=action(expires_in=value))), expected)
        for value in ['2016-11-10T15:29:07Z','2016-11-10T15:29:07+23:59','2016-11-10T15:29:07-01:00']:
            self.assertEqual(codes(response(actions=action(expires_at=value))), [])
        for value in ['2016-11-10t15:29:07z','2016-11-10T15:29:07.1Z','2026-02-29T00:00:00Z','2026-01-01T00:00:00+25:00']:
            self.assertIn('invalid-expires-at', codes(response(actions=action(expires_at=value))))
        self.assertEqual(codes(response(actions=action(expires_in=0,expires_at='2016-11-10T15:29:07Z'))), ['both-expiry-fields'])
    def test_batch_response_expires_at_leap_second(self):
        for value in ['1990-12-31T23:59:60Z','1990-12-31T15:59:60-08:00','2016-12-31T23:59:60+00:00','2015-06-30T23:59:60Z','2017-01-01T08:59:60+09:00','2016-12-31T23:59:60-00:00','1972-06-30T23:59:60Z']:
            self.assertEqual(codes(response(actions=action(expires_at=value))), [], value)
        # Wrong minute, day, or offset; second 61; month ends with no
        # announced leap second; and year-9999 edges that cannot be one.
        for value in ['1990-12-31T23:58:60Z','1990-12-30T23:59:60Z','1990-12-31T15:59:60Z','1990-12-31T23:59:60+01:00','1990-12-31T23:59:61Z','2014-01-31T23:59:60Z','2014-06-30T23:59:60Z','2017-12-31T23:59:60Z','2026-12-31T23:59:60Z','1971-12-31T23:59:60Z','9999-12-31T23:59:60Z','9999-12-31T23:59:60-01:00','0001-01-01T00:59:60+01:00']:
            self.assertIn('invalid-expires-at', codes(response(actions=action(expires_at=value))), value)

    def test_batch_response_with_request_cross_checks(self):
        download = {'operation':'download','objects':[{'oid':OID,'size':1}]}
        upload = {'operation':'upload','transfers':['basic'],'objects':[{'oid':OID,'size':1}]}
        self.assertIn('missing-download-action', codes(response(), download))
        self.assertEqual(codes(response(), upload), [])
        self.assertEqual(codes(response(actions={'upload':{'href':'x'},'verify':{'href':'x'}}), upload), [])
        self.assertIn('action-operation-mismatch', codes(response(actions=action()), upload))
        self.assertIn('action-operation-mismatch', codes(response(actions={'upload':{'href':'x'}}), download))
        self.assertIn('transfer-mismatch', codes({'transfer':'tus','objects':[]}, download))
        self.assertEqual(codes({'objects':[]}, download), [])
        self.assertIn('unexpected-oid', codes({'objects':[{'oid':'b'*64,'size':1}]}, upload))
