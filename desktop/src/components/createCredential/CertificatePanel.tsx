import React, { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { invoke } from '@tauri-apps/api/core';

type Report = { subject: string; issuer: string; serial: string; names: string[]; start: number; end: number; count: number; fingerprint: string };

export function CertificatePanel({ pem, change }: { pem: string; change?: (pem: string) => void }) {
  const { i18n } = useTranslation();
  const zh = i18n.language.startsWith('zh');
  const [report, setReport] = useState<Report>();
  const [error, setError] = useState('');
  const [pair, setPair] = useState('');
  const current = React.useRef(0);
  useEffect(() => {
    current.current++;
    setReport(undefined);
    setPair('');
    setError('');
    if (!pem.trim()) return;
    const id = current.current;
    const timer = setTimeout(() => {
      void invoke<Report>('inspect_certificate', { pem }).then(r => {
        if (id === current.current) setReport(r);
      }).catch(() => {
        if (id === current.current) setError(zh ? '证书格式无效，请检查 PEM 或 DER 文件。' : 'Invalid certificate. Check your PEM or DER file.');
      });
    }, 200);
    return () => { clearTimeout(timer); current.current++; };
  }, [pem, zh]);

  async function upload(file: File, checkKey: boolean) {
    const id = ++current.current;
    setPair('');
    setError('');
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error();
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (id !== current.current) return;
      const text = new TextDecoder().decode(bytes).trim();
      if (checkKey) {
        await invoke('inspect_certificate', { pem, key: text });
        if (id === current.current) setPair(zh ? '私钥匹配' : 'Private key matches');
      } else {
        let content = text;
        if (!text.startsWith('-----BEGIN')) {
          const encoded = btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''));
          content = '-----BEGIN CERTIFICATE-----\n' + encoded.match(/.{1,64}/g)?.join('\n') + '\n-----END CERTIFICATE-----';
        }
        await invoke('inspect_certificate', { pem: content });
        if (id === current.current) change?.(content);
      }
    } catch {
      if (id === current.current) setError(checkKey
        ? (zh ? '私钥不匹配或格式不支持。' : 'Key mismatch or unsupported format.')
        : (zh ? '请选择 2 MB 以内的 PEM 证书链或 DER 证书。' : 'Choose a PEM chain or DER certificate up to 2 MB.'));
    }
  }

  const fileInput = (key: boolean, label: string) => <label className="block text-sm">
    {label}
    <input type="file" className="mt-1 block w-full text-xs" accept={key ? '.pem,.key' : '.pem,.crt,.cer,.der'}
      onChange={e => { const file = e.target.files?.[0]; e.target.value = ''; if (file) void upload(file, key); }} />
  </label>;
  // Mount-time snapshot (purity rule: no Date.now() during render); the
  // expiry countdown only needs the moment the panel opened.
  const [now] = useState(() => Date.now() / 1000);
  const days = report ? Math.ceil((report.end - now) / 86400) : 0;
  return <div className="space-y-3 text-sm break-all">
    {change && fileInput(false, zh ? '导入 PEM 证书链或 DER 证书' : 'Import a PEM chain or DER certificate')}
    {report && <>
      <div className={days <= 30 || now < report.start ? 'font-semibold text-amber-600' : 'font-medium'}>
        {now < report.start ? (zh ? '尚未生效' : 'Not yet valid') : days <= 0 ? (zh ? '已过期' : 'Expired') :
          (zh ? '距到期 ' + days + ' 天' : days + ' days until expiry')}
      </div>
      <div>{new Date(report.start * 1000).toLocaleString()} – {new Date(report.end * 1000).toLocaleString()}</div>
      <div>{zh ? '主体' : 'Subject'} · {report.subject}</div>
      <div>{zh ? '签发者' : 'Issuer'} · {report.issuer}</div>
      <div>SAN · {report.names.join(', ') || '—'}</div>
      <div>{zh ? '序列号' : 'Serial'} · {report.serial}</div>
      <div className="font-mono">SHA-256 · {report.fingerprint}</div>
      <p>{zh ? '证书数量 ' + report.count + '，未检查信任链或吊销状态。' : report.count + ' certificate(s). Trust and revocation unchecked.'}</p>
      {fileInput(true, zh ? '本地配对检查（未加密 PEM 私钥，仅检查，不保存）' : 'Check an unencrypted PEM private key locally without saving it')}
      <div role="status">{pair}</div>
      {!change && <button type="button" className="btn-secondary" onClick={() => {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
        link.download = 'certificate.pem';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      }}>{zh ? '导出公开证书' : 'Export public PEM'}</button>}
    </>}
    {error && <p role="alert" className="text-red-600">{error}</p>}
  </div>;
}
