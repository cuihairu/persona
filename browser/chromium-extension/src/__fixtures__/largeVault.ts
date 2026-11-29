// EXT-1P-039 fixture: a 500-item cloud vault list spanning the kind set
// (mixed credential types, favorites, one tombstone, one decrypt
// failure, one conflict) — the shape the popup renders worst-case.

import type { CloudListItem } from '../cloudSync';

const KINDS = ['Password', 'TwoFactor', 'BankCard', 'SecureNote', 'SshKey', 'ApiKey', 'Identity'];
const SITES = ['github.com', 'gitlab.com', 'app.example.org', 'portal.bank.example', 'wiki.corp.example'];

export const LARGE_VAULT_SIZE = 500;

export function makeLargeVaultItems(size = LARGE_VAULT_SIZE): CloudListItem[] {
    const items: CloudListItem[] = [];
    for (let i = 0; i < size; i++) {
        const kind = KINDS[i % KINDS.length];
        items.push({
            item_id: `itm-${String(i).padStart(4, '0')}`,
            kind: 'login',
            deleted: i === 499,
            lamport: i + 1,
            device_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
            conflict_count: i === 250 ? 1 : 0,
            meta:
                i % 97 === 13
                    ? null
                    : {
                          identity_id: 'id-0000-0000',
                          name: `Item ${i}`,
                          credential_type: kind,
                          security_level: 'High',
                          url: `https://${SITES[i % SITES.length]}/login`,
                          username: i % 2 === 0 ? `user${i}@example.com` : null,
                          tags: i % 10 === 0 ? ['bulk'] : [],
                          is_favorite: i % 25 === 0,
                          is_active: true
                      },
            decrypt_error: i % 97 === 13 ? 'seal open failed' : undefined
        });
    }
    return items;
}
