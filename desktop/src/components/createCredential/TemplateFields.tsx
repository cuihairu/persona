import React from 'react';
import { useTranslation } from 'react-i18next';
import type { SecretField } from '@/types';
import { fieldsFor, isSecret } from './templates';
import { CertificatePanel } from './CertificatePanel';
import RevealSecretButton from '../RevealSecretButton';

type Values = Record<string, string>;
export function TemplateFields({ category, data, change, editing, id }: {
  category: string; data: Values; change?: (data: Values) => void; editing?: boolean; id?: string;
}) {
  const { i18n } = useTranslation();
  const zh = i18n.language.startsWith('zh');
  const set = (key: string, value: string) => change?.({ ...data, [key]: value, ['clear_' + key]: '' });
  return <div className="space-y-3">
    {fieldsFor(category)?.map(f => {
      const label = zh ? f.zh : f.en;
      const secret = isSecret(f);
      const value = data[f.key] ?? '';
      if (id) {
        if (f.kind === 'pem') return <CertificatePanel key={f.key} pem={value} />;
        if (secret) {
          const name = category === 'BankCard' ? f.key : category === 'ServerConfig' ? 'server_password' : 'template:' + f.key;
          return <div key={f.key}><RevealSecretButton credentialId={id} label={label} field={name as SecretField} /></div>;
        }
        return value ? <div className="break-all text-sm" key={f.key}><span className="label">{label}</span> {value}</div> : null;
      }
      const props = {
        value, required: f.required && !(secret && editing),
        autoComplete: secret ? 'new-password' : 'off',
        placeholder: secret && editing ? (zh ? '留空保留原值' : 'Leave blank to keep') : label,
        'aria-label': label,
        onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => set(f.key, e.target.value),
      };
      return <div key={f.key} className="space-y-2">
        <label className="label block">{label}{props.required && ' *'}
          {['codes','pem'].includes(f.kind)
            ? <textarea {...props} spellCheck={false} className="input mt-1 h-28 font-mono text-sm" />
            : <input {...props} className="input mt-1" type={secret ? 'password' : f.kind === 'port' ? 'number' : f.kind}
                min={f.kind === 'port' ? 1 : undefined} max={f.kind === 'port' ? 65535 : undefined}
                list={f.key === 'engine' ? 'database-engines' : undefined} />}
        </label>
        {editing && secret && !f.required && <label className="text-xs">
          <input type="checkbox" checked={!!data['clear_' + f.key]} onChange={e => change?.({ ...data, [f.key]: '', ['clear_' + f.key]: e.target.checked ? 'yes' : '' })} />
          {zh ? '清除已保存的值' : 'Clear saved value'}
        </label>}
        {f.key === 'engine' && <datalist id="database-engines">{['MySQL','PostgreSQL','Redis','MongoDB','SQL Server','Oracle','SQLite'].map(db => <option key={db}>{db}</option>)}</datalist>}
        {f.kind === 'pem' && <CertificatePanel pem={value} change={v => set(f.key, v)} />}
      </div>;
    })}
  </div>;
}
