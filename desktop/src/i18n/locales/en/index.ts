/**
 * English resources. zh-CN is the source of truth; keep keys in sync
 * (a missing key falls back to zh-CN by init config).
 */
import common from './shell';
import settingsPack from './settings';
import credentials from './credentials';
import ssh from './ssh';
import nm from './nm';
import wallet from './wallet';
import tools from './tools';
import org from './org';

export default {
  ...common,
  ...settingsPack,
  ...credentials,
  ...nm,
  ...ssh,
  ...wallet,
  ...tools,
  ...org,
};
