import { beforeAll, afterAll, test, expect } from 'vitest';
import { randomBytes } from 'node:crypto';
import pg from 'pg';
const { Client } = pg;

const tenantA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const tenantB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const rowA = '11111111-1111-4111-8111-111111111111';
const rowB = '22222222-2222-4222-8222-222222222222';
let admin;
let appClient;
let testPassword;

async function asTenant(tenant, sql, params = []) {
  await appClient.query('BEGIN');
  try {
    await appClient.query('SET LOCAL ROLE app_runtime');
    if (tenant) await appClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenant]);
    const result = params.length ? await appClient.query(sql, params) : await appClient.query(sql);
    await appClient.query('ROLLBACK');
    return result;
  } catch (error) {
    await appClient.query('ROLLBACK');
    throw error;
  }
}

beforeAll(async () => {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL must point to a disposable PostgreSQL 16 database');
  admin = new Client({ connectionString: process.env.DATABASE_URL });
  await admin.connect();
  await admin.query('DROP TABLE IF EXISTS tenant_records CASCADE');
  await admin.query('DROP ROLE IF EXISTS app_test_login');
  await admin.query("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_runtime') THEN DROP OWNED BY app_runtime; END IF; END $$;");
  await admin.query('DROP ROLE IF EXISTS app_runtime');
  const fs = await import('node:fs/promises');
  await admin.query(await fs.readFile(new URL('../sql/001_init.sql', import.meta.url), 'utf8'));
  testPassword = randomBytes(32).toString('hex');
  await admin.query(`CREATE ROLE app_test_login LOGIN NOBYPASSRLS PASSWORD '${testPassword}'`);
  await admin.query('GRANT app_runtime TO app_test_login');
  const appUrl = new URL(process.env.DATABASE_URL);
  appUrl.username = 'app_test_login';
  appUrl.password = testPassword;
  appClient = new Client({ connectionString: appUrl.toString() });
  await appClient.connect();
  await admin.query(
    'INSERT INTO tenant_records(id, tenant_id, payload) VALUES ($1,$2,$3),($4,$5,$6)',
    [rowA, tenantA, 'A-only', rowB, tenantB, 'B-only']
  );
});

afterAll(async () => {
  if (appClient) await appClient.end();
  if (admin) {
    await admin.query('DROP TABLE IF EXISTS tenant_records CASCADE');
    await admin.query('DROP ROLE IF EXISTS app_test_login');
    await admin.query("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_runtime') THEN DROP OWNED BY app_runtime; END IF; END $$;");
    await admin.query('DROP ROLE IF EXISTS app_runtime');
    await admin.end();
  }
});

test('IDOR: tenant A cannot read tenant B row, even by guessed UUID', async () => {
  const result = await asTenant(tenantA, 'SELECT payload FROM tenant_records WHERE id = $1', [rowB]);
  expect(result.rows).toHaveLength(0);
});

test('IDOR: tenant A cannot update tenant B row', async () => {
  const result = await asTenant(tenantA, "UPDATE tenant_records SET payload='tampered' WHERE id=$1 RETURNING id", [rowB]);
  expect(result.rows).toHaveLength(0);
});

test('missing tenant context exposes no rows', async () => {
  const result = await asTenant(null, 'SELECT id FROM tenant_records');
  expect(result.rows).toHaveLength(0);
});

test('tenant A sees only its own records', async () => {
  const result = await asTenant(tenantA, 'SELECT tenant_id FROM tenant_records');
  expect(result.rows).toHaveLength(1);
  expect(result.rows[0].tenant_id).toBe(tenantA);
});

test('runtime role is NOBYPASSRLS and cannot elevate to postgres', async () => {
  const flags = await admin.query("SELECT rolbypassrls FROM pg_roles WHERE rolname='app_runtime'");
  expect(flags.rows[0].rolbypassrls).toBe(false);
  await appClient.query('BEGIN');
  await appClient.query('SET LOCAL ROLE app_runtime');
  await expect(appClient.query('SET ROLE postgres')).rejects.toBeTruthy();
  await appClient.query('ROLLBACK');
});

test('row_security=off refuses a query rather than bypassing forced RLS', async () => {
  await expect(asTenant(tenantA, "SET LOCAL row_security = off; SELECT id FROM tenant_records")).rejects.toBeTruthy();
});
