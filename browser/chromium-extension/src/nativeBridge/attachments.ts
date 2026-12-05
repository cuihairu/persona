import { defaultNativeHost } from './transport.js';
import type { NativeBridgeResponse } from './types.js';
import { sendAuthedNativeMessage } from './pairing.js';

export interface BridgeAttachmentPayload {
    id: string;
    filename: string;
    mime_type: string;
    size: number;
    is_encrypted: boolean;
    created_at: string;
}

export interface ListAttachmentsResponsePayload {
    item_id: string;
    attachments: BridgeAttachmentPayload[];
}

/**
 * List an item's attachments (metadata only — bytes ride
 * downloadAttachment). Session-gated; the item's identity must be active.
 */
export async function listAttachments(
    itemId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListAttachmentsResponsePayload>> {
    return sendAuthedNativeMessage<ListAttachmentsResponsePayload>(
        'list_attachments',
        { item_id: itemId },
        host
    );
}

export interface DownloadAttachmentResponsePayload {
    attachment_id: string;
    filename: string;
    mime_type: string;
    size: number;
    data_b64: string;
}

/**
 * Download one attachment's decrypted content as base64. Copy-class read
 * (gesture required, size-capped native-side).
 */
export async function downloadAttachment(
    attachmentId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<DownloadAttachmentResponsePayload>> {
    return sendAuthedNativeMessage<DownloadAttachmentResponsePayload>(
        'download_attachment',
        { attachment_id: attachmentId, user_gesture: true },
        host
    );
}

export interface DeleteAttachmentResponsePayload {
    deleted: boolean;
    attachment_id: string;
}

/**
 * Delete one attachment (blob + metadata). Write path, gesture required.
 */
export async function deleteAttachment(
    attachmentId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<DeleteAttachmentResponsePayload>> {
    return sendAuthedNativeMessage<DeleteAttachmentResponsePayload>(
        'delete_attachment',
        { attachment_id: attachmentId, user_gesture: true },
        host
    );
}

export interface ListAttachmentItemsResponsePayload {
    /** Item ids carrying at least one active attachment on this device
     * (the Documents sidebar bucket; device-local — blobs do not sync). */
    item_ids: string[];
}

/**
 * List the item ids that carry attachments on this device (the popup
 * Documents sidebar bucket). Read-only, session-gated.
 */
export async function listAttachmentItems(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListAttachmentItemsResponsePayload>> {
    return sendAuthedNativeMessage<ListAttachmentItemsResponsePayload>(
        'list_attachment_items',
        {},
        host
    );
}
