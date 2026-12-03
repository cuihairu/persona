/** 数字匹配授权（number matching）文案。zh-CN 为基准语言。 */
export default {
  nmApproval: {
    ariaLabel: '数字匹配授权',
    title: '授权请求',
    description: '另一台设备正在请求敏感操作授权。请输入该设备屏幕上显示的数字以批准。',
    sameDeviceDescription: '本设备正在请求敏感操作授权。',
    device: '设备',
    operation: '操作',
    time: '时间',
    enterNumber: '请输入发起设备显示的 {{digits}} 位数字',
    expiresIn: '{{seconds}} 秒后过期',
    moreQueued: '还有 {{count}} 个请求在等待',
    approve: '批准',
    deny: '拒绝',
    panic: '不是本人',
    notifTitle: '授权请求',
    notifBody: '一台设备正在等待你的数字匹配批准。',
    respondFailed: '提交决定失败',
  },
  nmChallenge: {
    ariaLabel: '授权挑战',
    title: '请在你的另一台设备上批准',
    description: '在配对设备上输入此数字以批准该操作。数字很快过期。',
    cancel: '取消',
    expiresIn: '剩余 {{seconds}} 秒',
  },
};
