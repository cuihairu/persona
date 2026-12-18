import { CATEGORY_TYPES } from '../sidebarNav';
import { CREDENTIAL_TYPE_OPTIONS, buildCredentialDataRequest } from './credentialFormModel';
import { fieldsFor, templateTypes } from './templates';

it('offers every type exactly once and connects it to a sidebar category', () => {
  expect(new Set(CREDENTIAL_TYPE_OPTIONS).size).toBe(CREDENTIAL_TYPE_OPTIONS.length);
  for (const type of CREDENTIAL_TYPE_OPTIONS) {
    expect(Object.values(CATEGORY_TYPES).flat().filter(t => t === type)).toEqual([type]);
  }
  for (const name of templateTypes) {
    const fields = fieldsFor(name)!;
    expect(new Set(fields.map(f => f.key)).size).toBe(fields.length);
    expect(fields.every(f => f.zh && f.en)).toBe(true);
  }
});

it('omits untouched passwords on edit and requires an explicit clear', () => {
  const request = (patch: object) => buildCredentialDataRequest('Database', {
    engine: 'Redis', host: 'localhost', password: '', ...patch,
  }, '');
  expect(request({})).toEqual({ type: 'Template', category: 'Database',
    values: { engine: 'Redis', host: 'localhost', port: '', database: '', user: '', tls: '' } });
  expect(request({clear_password: true})).toMatchObject({values: {password: ''}});
  expect(request({password: 'changed'})).toMatchObject({values: {password: 'changed'}});
});
