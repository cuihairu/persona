import { POPUP_I18N, applyPopupI18n } from './popupI18n.js';
import { setupAccount } from './popup/account.js';
import { setupConnection } from './popup/connection.js';
import { setupEditItem } from './popup/editItem.js';
import { setupGenerator } from './popup/generator.js';
import { setupNewItem } from './popup/newItem.js';
import { setupSettings } from './popup/settings.js';
import { setupShell } from './popup/shell.js';
import { setupSuggestions } from './popup/suggestions.js';
import { setupTrash } from './popup/trash.js';
import { setupVaultDetail } from './popup/vaultDetail.js';
import { setupVaultList } from './popup/vaultList.js';
import { setupVaultSync } from './popup/vaultSync.js';
import { setupWatchtower } from './popup/watchtower.js';

// Localize the markup before anything else: Chrome never substitutes
// __MSG_x__ in HTML pages, so the en defaults baked into popup.html must be
// overwritten with the active-locale strings at init.
applyPopupI18n(document, POPUP_I18N, (key) => chrome.i18n.getMessage(key));

const detailPaneEl = document.getElementById('detailPane');
const searchInput = document.querySelector<HTMLInputElement>('#searchInput');
const connection = setupConnection();
setupGenerator();
const suggestions = setupSuggestions();
const vaultList = setupVaultList({
    searchInput,
    openVaultDetail: (item) => detail.openVaultDetail(item),
    pullAndRender: (connection) => sync.pullAndRender(connection)
});
const sync = setupVaultSync(vaultList);
const newItem = setupNewItem({
    detailPaneEl,
    hideEditPane: () => editItem.hideEditPane(),
    getActiveTabOrigin: suggestions.getActiveTabOrigin,
    setCloudStatus: vaultList.setCloudStatus,
    initCloudVault: sync.initCloudVault,
    refreshAutofill: suggestions.refreshAutofill
});
const editItem = setupEditItem({
    detailPaneEl,
    hideNewItemForm: newItem.hideNewItemForm,
    setCloudStatus: vaultList.setCloudStatus,
    initCloudVault: sync.initCloudVault,
    refreshAutofill: suggestions.refreshAutofill,
    openVaultDetail: (item) => detail.openVaultDetail(item)
});
const detail = setupVaultDetail({
    detailPaneEl,
    getActiveTabOrigin: suggestions.getActiveTabOrigin,
    openEditPane: editItem.openEditPane,
    initCloudVault: sync.initCloudVault,
    setNewItemOpen: newItem.setNewItemOpen,
    hideEditPane: editItem.hideEditPane
});
const account = setupAccount();
const watchtower = setupWatchtower({ showDetail: detail.showDetail });
const trash = setupTrash();
const settings = setupSettings({
    statusEl: connection.statusEl,
    refreshStoredStatus: connection.refreshStoredStatus,
    initCloudVault: sync.initCloudVault
});
setupShell(searchInput, vaultList);

document.addEventListener('DOMContentLoaded', () => {
    void connection.refreshStoredStatus();
    void connection.refreshForms();
    void connection.refreshPairing().catch(() => null);
    void suggestions.refreshAutofill().catch(() => null);
    void settings.refreshSettings().catch(() => null);
    void sync.initCloudVault().catch(() => null);
    void account.refreshAccountStatus().catch(() => null);
    void watchtower.refreshWatchtower().catch(() => null);
    void trash.refresh().catch(() => null);
});
