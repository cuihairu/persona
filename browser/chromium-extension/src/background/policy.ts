import { type DomainPolicy, type DomainAssessment, evaluateDomain, upsertPolicy, removePolicy } from '../domainPolicy.js';
import { POLICY_KEY, FORMS_KEY } from './keys.js';

export async function getPolicies(): Promise<DomainPolicy[]> {
    return new Promise((resolve) => {
        chrome.storage.local.get(POLICY_KEY, (value) => resolve((value?.[POLICY_KEY] as DomainPolicy[] | undefined) ?? []));
    });
}

async function setPolicies(policies: DomainPolicy[]): Promise<void> {
    return new Promise((resolve) => {
        chrome.storage.local.set({ [POLICY_KEY]: policies }, () => resolve());
    });
}

async function getFormsSnapshot(): Promise<
    | {
          host: string;
          forms: unknown[];
          capturedAt: number;
          assessment?: DomainAssessment;
      }
    | undefined
> {
    return new Promise((resolve) => {
        // explicit assertion needed after @types/chrome narrowed the storage.get callback index type (get/set share the same shape, the contract lives in this function's signature)
        chrome.storage.local.get(FORMS_KEY, (value) =>
            resolve(value?.[FORMS_KEY] as { host: string; forms: unknown[]; capturedAt: number; assessment?: DomainAssessment } | undefined),
        );
    });
}

const MAX_TRACKED_FRAMES = 8;

interface FrameSnapshot {
    host: string;
    forms: unknown[];
    capturedAt: number;
}

/**
 * Store the newest snapshot per frame and derive the payload the popup reads.
 * The top frame (id 0) always wins when it has reported; otherwise the most
 * recent frame does, so a page whose form lives in an iframe still shows
 * something useful before/without a top-frame scan. Frames are pruned to a
 * handful of newest entries — ad-heavy pages can host dozens.
 */
export async function updateFormsSnapshot(host: string, forms: unknown[], frameId: number) {
    const policies = await getPolicies();
    const assessment = evaluateDomain(host, policies);
    const existing = (await getFormsSnapshot()) as
        | (Record<string, any> & { frames?: Record<string, FrameSnapshot> })
        | undefined;
    const frames: Record<string, FrameSnapshot> = { ...(existing?.frames ?? {}) };
    frames[String(frameId)] = { host, forms, capturedAt: Date.now() };

    const keys = Object.keys(frames);
    if (keys.length > MAX_TRACKED_FRAMES) {
        const newestFirst = keys.sort(
            (a, b) => (frames[b].capturedAt ?? 0) - (frames[a].capturedAt ?? 0)
        );
        const kept = newestFirst.slice(0, MAX_TRACKED_FRAMES);
        if (frames['0']) kept.push('0');
        for (const key of keys) {
            if (!kept.includes(key)) delete frames[key];
        }
    }

    const primary = frames['0'] ?? frames[Object.keys(frames).sort(
        (a, b) => (frames[b].capturedAt ?? 0) - (frames[a].capturedAt ?? 0)
    )[0]];
    if (!primary) return;

    const payload = {
        host: primary.host,
        forms: primary.forms,
        capturedAt: primary.capturedAt,
        assessment: evaluateDomain(primary.host, policies),
        frameCount: Object.keys(frames).length
    };
    await chrome.storage.local.set({ [FORMS_KEY]: { ...payload, frames } });
}

async function refreshAssessment() {
    const [snapshot, policies] = await Promise.all([getFormsSnapshot(), getPolicies()]);
    if (!snapshot?.host) return;
    const assessment = evaluateDomain(snapshot.host, policies);
    await chrome.storage.local.set({ [FORMS_KEY]: { ...snapshot, assessment } });
}

export async function handlePolicyUpdate(host: string, trust: 'trusted' | 'blocked', note?: string) {
    const policies = await getPolicies();
    const next = upsertPolicy(policies, {
        host,
        trust,
        note,
        updatedAt: Date.now()
    });
    await setPolicies(next);
    await refreshAssessment();
    return next;
}

export async function handlePolicyRemoval(host: string) {
    const policies = await getPolicies();
    const next = removePolicy(policies, host);
    await setPolicies(next);
    await refreshAssessment();
    return next;
}
