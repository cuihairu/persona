import registry from '../../../../core/src/credential_templates.json';
import type { CredentialType } from '@/types';

export type Field = { key: string; en: string; zh: string; kind: string; required: boolean };
export const templateTypes = Object.keys(registry) as CredentialType[];
export const fieldsFor = (type: string): Field[] | undefined =>
  Object.hasOwn(registry, type) ? registry[type as keyof typeof registry] : undefined;
export const isSecret = (field: Field) => ['secret', 'codes'].includes(field.kind);

export function templateValues(fields: Field[], data: Record<string, unknown>) {
  const values: Record<string, string> = {};
  for (const f of fields) {
    const value = String(data[f.key] ?? '');
    if (isSecret(f) && !value && !data['clear_' + f.key]) continue;
    values[f.key] = value;
  }
  return values;
}
