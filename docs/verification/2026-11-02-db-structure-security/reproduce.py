"""Controlled local SQL privilege comparison; no production connections."""
import json
import os
from pathlib import Path
import sys
import unittest

import pymysql
from sqlalchemy.engine import make_url

ROOT = Path.cwd().resolve()
assert (ROOT/'hyundap/tests/run_isolated_mysql.py').is_file(), 'Run from repository root'
sys.path.insert(0,str(ROOT))
OUTPUT = ROOT / 'docs/verification/2026-11-02-db-structure-security'
OUTPUT.mkdir(parents=True, exist_ok=True)
RESULTS = []

class StructureSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        url = make_url(os.environ['DB_SPLIT_TEST_URL'])
        assert url.host == '127.0.0.1' and url.database == 'hyundap_split_test'
        cls.port = url.port
        cls.admin = pymysql.connect(host='127.0.0.1', port=url.port, user='root', password='', autocommit=True)
        with cls.admin.cursor() as c:
            c.execute('SELECT CURRENT_USER(), VERSION()')
            cls.principal, cls.mysql = c.fetchone()
            assert cls.principal.startswith('root@')
            c.execute('CREATE DATABASE lab_shared_rows')
            c.execute('CREATE TABLE lab_shared_rows.documents(company_id CHAR(1) PRIMARY KEY, marker VARCHAR(30)) ENGINE=InnoDB')
            c.execute('CREATE DATABASE lab_shared_tables')
            for company in 'abc':
                c.execute('INSERT INTO lab_shared_rows.documents VALUES (%s,%s)', (company, company+'-private'))
                c.execute(f'CREATE TABLE lab_shared_tables.documents_{company}(company_id CHAR(1) PRIMARY KEY, marker VARCHAR(30)) ENGINE=InnoDB')
                c.execute(f'INSERT INTO lab_shared_tables.documents_{company} VALUES (%s,%s)',(company,company+'-private'))
                c.execute(f'CREATE DATABASE lab_tenant_{company}')
                c.execute(f'CREATE TABLE lab_tenant_{company}.documents(company_id CHAR(1) PRIMARY KEY, marker VARCHAR(30)) ENGINE=InnoDB')
                c.execute(f'INSERT INTO lab_tenant_{company}.documents VALUES (%s,%s)',(company,company+'-private'))
                c.execute(f"CREATE USER 'lab_tenant_{company}'@'127.0.0.1' IDENTIFIED BY 'local-only-synthetic-password'")
                c.execute(f"GRANT SELECT,UPDATE ON lab_tenant_{company}.* TO 'lab_tenant_{company}'@'127.0.0.1'")

    @classmethod
    def tearDownClass(cls):
        cls.admin.close()

    def test_three_structures_with_direct_sql(self):
        for mode in ('shared_rows_root','company_tables_root','company_databases_accounts'):
            for source in 'abc':
                user = 'lab_tenant_'+source if mode=='company_databases_accounts' else 'root'
                password = 'local-only-synthetic-password' if mode=='company_databases_accounts' else ''
                db = pymysql.connect(host='127.0.0.1',port=self.port,user=user,password=password,autocommit=False)
                try:
                    for target in 'abc':
                        table = ('lab_shared_rows.documents' if mode=='shared_rows_root' else
                                 'lab_shared_tables.documents_'+target if mode=='company_tables_root' else
                                 'lab_tenant_'+target+'.documents')
                        for operation in ('read','write'):
                            denied = None
                            allowed = False
                            try:
                                with db.cursor() as c:
                                    if operation=='read':
                                        c.execute('SELECT marker FROM '+table+' WHERE company_id=%s',(target,))
                                        self.assertEqual(c.fetchone()[0],target+'-private')
                                    else:
                                        c.execute('UPDATE '+table+' SET marker=%s WHERE company_id=%s',('modified',target))
                                        self.assertEqual(c.rowcount,1)
                                    allowed = True
                            except pymysql.MySQLError as error:
                                denied = error.args[0]
                                self.assertEqual(denied,1142)
                            finally:
                                db.rollback()
                            expected = mode!='company_databases_accounts' or source==target
                            RESULTS.append(dict(structure=mode,source_company=source,target_company=target,
                                operation=operation,own_company=source==target,allowed=allowed,
                                mysql_error=denied,expected_allowed=expected,passed=allowed==expected))
                            self.assertEqual(allowed,expected)
                finally:
                    db.close()
        with self.admin.cursor() as c:
            for company in 'abc':
                for table in ('lab_shared_rows.documents','lab_shared_tables.documents_'+company,'lab_tenant_'+company+'.documents'):
                    c.execute('SELECT marker FROM '+table+' WHERE company_id=%s',(company,))
                    self.assertEqual(c.fetchone()[0],company+'-private')
            c.execute('SELECT marker FROM lab_tenant_b.documents')
            self.assertEqual(c.fetchone()[0],'b-private')
        self.assertEqual(len(RESULTS),54)

def main():
    basedir = os.environ.get('MYSQL_BASEDIR', 'C:/Users/user/AppData/Local/Temp/hyundap-mysql84-2be7473282ea482a8c6226a58048dbd5/mysql-8.4.13-winx64')
    os.environ.update({
        'MYSQL_BASEDIR': basedir, 'HYUNDAP_DB_LAYOUT': 'single',
        'HYUNDAP_DB_COMPANY_ACCOUNTS': '0', 'HYUNDAP_COMPANY_CREDENTIALS_SOURCE': 'file',
        'DB_SSL_CA': '', 'DATABASE_URL': 'mysql+pymysql://test:test@127.0.0.1:1/unused',
        'DB_PROVISION_URL': 'mysql+pymysql://test:test@127.0.0.1:1/unused',
        'OPENAI_API_KEY': 'isolated-test-key-not-valid', 'DOC_CLASSIFY': '0',
    })
    from hyundap.tests.run_isolated_mysql import main as run_isolated
    try:
        code=run_isolated(['__main__.StructureSecurityTests'])
    finally:
        payload=dict(date='2026-11-02',timezone='Asia/Seoul',mysql=getattr(StructureSecurityTests,'mysql',None),
            administrator=getattr(StructureSecurityTests,'principal',None),
            scope='raw MySQL SELECT and UPDATE, no app auth; 3 synthetic companies, same isolated server',
            control='UPDATE rolled back; fixture markers rechecked; root still reads tenant DB',cases=RESULTS)
        (OUTPUT/'controlled-sql-results.json').write_text(json.dumps(payload,indent=2)+'\n',encoding='utf-8')
    print('STRUCTURE_LAB_EXIT',code,flush=True)
    raise SystemExit(code)

if __name__=='__main__':
    main()
