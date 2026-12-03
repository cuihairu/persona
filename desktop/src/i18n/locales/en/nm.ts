/** English strings for number-matching authorization (zh-CN is the source of truth). */
export default {
  nmApproval: {
    ariaLabel: 'Number matching approval',
    title: 'Authorization request',
    description:
      'Another device is requesting authorization for a sensitive operation. Type the number shown on that device to approve.',
    sameDeviceDescription: 'This device is requesting authorization for a sensitive operation.',
    device: 'Device',
    operation: 'Operation',
    relyingParty: 'Website / app',
    fromIp: 'from {{ip}}',
    time: 'Time',
    enterNumber: 'Type the {{digits}}-digit number shown on the requesting device',
    expiresIn: 'Expires in {{seconds}}s',
    moreQueued: '{{count}} more request(s) waiting',
    approve: 'Approve',
    deny: 'Deny',
    panic: 'Not me',
    notifTitle: 'Authorization request',
    notifBody: 'A device is waiting for your number-matching approval.',
    respondFailed: 'Failed to submit the decision',
  },
  nmChallenge: {
    ariaLabel: 'Authorization challenge',
    title: 'Approve on your other device',
    description: 'Type this number on the paired device to approve the operation. It expires shortly.',
    cancel: 'Cancel',
    expiresIn: '{{seconds}}s remaining',
  },
};
