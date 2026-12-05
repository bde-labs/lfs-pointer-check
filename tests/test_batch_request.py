import unittest
from lfs_pointer_check import check_batch_request_data

OID = 'a'*64

def req(**kw):
    return {'operation':'download', 'objects':[{'oid':OID,'size':1}], **kw}

def errors(data):
    return [f.code for f in check_batch_request_data(data) if f.severity == 'error']

class RequestTests(unittest.TestCase):
    def test_batch_request_valid_variants(self):
        for data in [req(ref={'name':'refs/heads/main'}, transfers=['basic']), req(operation='upload'), req(ref=None), req(objects=[]), req(extra=1, ref={'name':'refs/a','x':1}, objects=[{'oid':OID,'size':1,'x':1}])]:
            self.assertEqual(errors(data), [])
    def test_batch_request_invalid_root_and_operation(self):
        for data in [[], {'objects':[]}, req(operation='delete')]:
            self.assertTrue(errors(data))
    def test_batch_request_invalid_transfers_ref_hash_algo(self):
        for data in [req(transfers=[]), req(transfers=None), req(transfers=[1]), req(ref='bad'), req(ref={}), req(ref={'name':'main'}), req(ref={'name':'refs/'}), req(hash_algo=''), req(hash_algo=None)]:
            self.assertTrue(errors(data))
    def test_batch_request_objects_and_oid_warning(self):
        findings = check_batch_request_data(req(objects=[{'oid':'12345678','size':1}]))
        self.assertEqual([f.code for f in findings], ['non-sha256-oid'])
        for obj in [{'oid':OID,'size':-1}, {'oid':OID,'size':True}, {'oid':OID,'size':1.5}, {'size':1}, {'oid':'','size':1}, {'oid':'a\n','size':1}, 'bad']:
            self.assertTrue(errors(req(objects=[obj])))
        self.assertTrue(errors(req(objects={})))
