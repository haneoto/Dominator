// Sparkle / Clash Party / FlClash 覆写脚本，兼容 mihomo / Concord 内核
// 入口为 main(config)，接收订阅配置对象并返回修改后的对象；脚本在订阅配置下载后、应用内覆写前执行。
// 合并语义：对象用 Object.assign 合并，数组与需整体替换的对象直接赋值。
// 注意：应用内 DNS 覆写项优先级高于本脚本，在应用内设置 DNS 会覆盖此处配置。

function main(config) {
  // DNS：整体替换订阅中的 dns 对象
  config.dns = {
    enable: true,
    ipv6: false,
    'enhanced-mode': 'fake-ip',
    'fake-ip-range': '198.18.0.1/16',
    'fake-ip-filter': [
      '+.lan',
      '+.localdomain',
      '+.local',
      '+.localhost',
      '+.home.arpa',
      '+.msftconnecttest.com',
      '+.msftncsi.com',
      'time.*.com',
      'ntp.*.com',
      '+.ntp.org.cn',
      '+.pool.ntp.org',
      '+.ntp.aliyun.com',
      'ntp.tencent.com',
      'stun.*.*',
      '*.stun.*.*',
      'localhost.ptlogin2.qq.com',
      'localhost.sec.qq.com',
      '+.market.xiaomi.com',
    ],
    'prefer-h3': false,
    'direct-nameserver-follow-policy': true,
    'default-nameserver': [
      'quic://223.5.5.5:853',
      'tls://223.5.5.5:853',
      'tls://1.12.12.12:853',
    ],
    nameserver: [
      'https://1.1.1.1/dns-query#Proxies',
      'https://208.67.222.222/dns-query#Proxies',
    ],
    'proxy-server-nameserver': [
      'quic://223.5.5.5:853',
      'https://1.12.12.12/dns-query',
    ],
    'direct-nameserver': [
      'quic://223.6.6.6:853',
      'https://120.53.53.53/dns-query',
    ],
    // 以上本地 DNS 分流仅对直连与非代理域名生效，代理域名直接走远程解析。
    // nameserver-policy 整体替换
    'nameserver-policy': {
      'geosite:private': ['system'],
      'geosite:category-ads-all': 'rcode://success',
      'geosite:alibaba,aliyun,youku': [
        'quic://223.5.5.5:853',
        'quic://223.6.6.6:853',
      ],
      'geosite:tencent,qcloud,bilibili,xiaomi': [
        'https://1.12.12.12/dns-query',
        'https://120.53.53.53/dns-query',
      ],
      'geosite:bytedance': ['180.184.1.1', '180.184.2.2'],
      'geosite:baidu,iqiyi': [
        'quic://223.5.5.5:853',
        'https://1.12.12.12/dns-query',
      ],
      'geosite:cn,microsoft,apple': [
        'quic://223.5.5.5:853',
        'https://1.12.12.12/dns-query',
      ],
      'rule-set:Personal_Direct,Region_CN': [
        'quic://223.5.5.5:853',
        'https://1.12.12.12/dns-query',
      ],
    },
  };


  // hosts：整体替换为空对象
  config.hosts = {};

  // sniffer 深合并，skip-dst-address 数组整体替换
  config.sniffer = Object.assign({}, config.sniffer, {
    'skip-dst-address': [
      '91.108.56.0/22',
      '91.108.4.0/22',
      '91.108.8.0/22',
      '91.108.16.0/22',
      '91.108.12.0/22',
      '149.154.160.0/20',
      '91.105.192.0/23',
      '91.108.20.0/22',
      '185.76.151.0/24',
      '2001:b28:f23d::/48',
      '2001:b28:f23f::/48',
      '2001:67c:4e8::/48',
      '2001:b28:f23c::/48',
      '2a0a:f280::/32',
    ],
  });

  // 跳过 Telegram IP 的域名嗅探，官方 CIDR 列表：https://core.telegram.org/resources/cidr.txt

  // 平时只用系统代理不用管 fake-ip 方面的设置，fake-ip 作用于 TUN（虚拟网卡）模式。

  // 代理组图标：Koolson/Qure 彩色图标集（FlClash / Sparkle 的 icon 字段接受图片 URL）
  var ICON_BASE = 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/';

  config['proxy-groups'] = [
    // 节点选择：
    {
      name: 'Proxies',
      type: 'select',
      proxies: ['Low-rate', 'JP', 'TW', 'HK', 'SG', 'US'],
      'include-all': true,
      icon: ICON_BASE + 'Proxy.png',
    },
    // 常用切换分组：
    {
      name: 'CDN/DL-Global',
      type: 'select',
      proxies: ['Low-rate', 'Proxies', 'PASS', 'DIRECT', 'JP', 'US', 'TW', 'HK', 'SG'],
      'include-all': true,
      icon: ICON_BASE + 'Download.png',
    },
    {
      name: 'bilibili-CN/HMT',
      type: 'select',
      proxies: ['DIRECT', 'TW', 'HK', 'PASS'],
      'include-all': true,
      filter: '(?i)澳门|Macao|MO',
      icon: ICON_BASE + 'bilibili.png',
    },
    {
      name: 'IQ',
      type: 'select',
      proxies: ['TW', 'SG', 'HK'],
      'include-all': true,
      filter:
        '(?i)越南|Vietnam|泰国|Thailand|印度尼西亚|Indonesia|菲律宾|Philippines|马来西亚|Malaysia|文莱|Brunei|柬埔寨|Kampuchea|老挝|Laos|缅甸|Burma',
      icon: ICON_BASE + 'iQIYI.png',
    },
    {
      name: 'YouTube',
      type: 'select',
      proxies: ['Proxies', 'Low-rate', 'JP', 'TW', 'HK', 'SG', 'US'],
      icon: ICON_BASE + 'YouTube.png',
    },
    {
      name: 'SNS-CN',
      type: 'select',
      proxies: ['DIRECT', 'Proxies', 'JP', 'TW', 'HK', 'SG', 'US'],
      'include-all': true,
      icon: ICON_BASE + 'Domestic.png',
    },
    {
      name: 'Low-rate',
      'include-all': true,
      filter: '(?i)X]',
      'exclude-filter': '(?i)XSUS',
      type: 'select',
      icon: ICON_BASE + 'Speedtest.png',
    },
    // 地区节点选择：
    {
      name: 'JP',
      'include-all': true,
      filter: '(?i)日本|川日|东京|大阪|泉日|埼玉|沪日|深日|JP|Japan',
      'exclude-filter': '(?i)XSUS',
      type: 'select',
      icon: ICON_BASE + 'Japan.png',
    },
    {
      name: 'TW',
      'include-all': true,
      filter: '(?i)台|新北|彰化|TW|Taiwan',
      'exclude-filter': '(?i)XSUS',
      type: 'select',
      icon: ICON_BASE + 'Taiwan.png',
    },
    {
      name: 'HK',
      'include-all': true,
      filter: '(?i)港|HK|hk|Hong Kong|HongKong|hongkong',
      'exclude-filter': '(?i)XSUS',
      type: 'select',
      icon: ICON_BASE + 'Hong_Kong.png',
    },
    {
      name: 'SG',
      'include-all': true,
      filter: '(?i)新加坡|坡|狮城|SG|Singapore',
      'exclude-filter': '(?i)XSUS',
      type: 'select',
      icon: ICON_BASE + 'Singapore.png',
    },
    {
      name: 'US',
      'include-all': true,
      filter:
        '(?i)美|波特兰|达拉斯|俄勒冈|凤凰城|费利蒙|硅谷|拉斯维加斯|洛杉矶|圣何塞|圣克拉拉|西雅图|芝加哥|US|United States',
      'exclude-filter': '(?i)XSUS|Telus|ATPlus',
      type: 'select',
      icon: ICON_BASE + 'United_States.png',
    },
    // 不常用切换分组：
    {
      name: 'AI',
      type: 'select',
      proxies: ['US', 'JP', 'TW', 'HK', 'SG', 'Proxies'],
      'include-all': true,
      icon: ICON_BASE + 'AI.png',
    },
    {
      name: 'Microsoft',
      type: 'select',
      proxies: ['DIRECT', 'Proxies', 'JP', 'US', 'HK', 'TW', 'SG'],
      'include-all': true,
      icon: ICON_BASE + 'Microsoft.png',
    },
    {
      name: 'Amazon',
      type: 'select',
      proxies: ['Proxies', 'JP', 'US', 'HK', 'TW', 'SG'],
      icon: ICON_BASE + 'Amazon.png',
    },
    {
      name: 'Netflix',
      type: 'select',
      proxies: ['Proxies', 'JP', 'TW', 'HK', 'SG', 'US'],
      icon: ICON_BASE + 'Netflix.png',
    },
    // 已停用：WeTV / Viki / YOUKU
    {
      name: 'ABEMA',
      type: 'select',
      proxies: ['Proxies', 'JP'],
      'include-all': true,
      filter: '(?i)日本|川日|东京|大阪|泉日|埼玉|沪日|深日|JP|Japan',
      icon: ICON_BASE + 'AbemaTV.png',
    },
    {
      name: 'X',
      type: 'select',
      proxies: ['Proxies', 'JP', 'TW', 'HK', 'US', 'SG'],
      'include-all': true,
      icon: ICON_BASE + 'X.png',
    },
    {
      name: 'Telegram',
      type: 'select',
      proxies: ['Proxies', 'SG', 'JP', 'TW', 'HK', 'US'],
      'include-all': true,
      icon: ICON_BASE + 'Telegram.png',
    },
    {
      name: 'Reject',
      type: 'select',
      proxies: ['REJECT', 'PASS'],
      // PASS 为跳过策略，忽略本项规则继续向下查询。Clash.Meta（mihomo）内核专属特性。
      icon: ICON_BASE + 'Reject.png',
    },
  ];

  // GLOBAL：替代内核内置 GLOBAL 以设置图标；成员由上方分组自动生成，增删分组无需手动同步。
  // hidden: true 使规则模式下隐藏，仅在全局模式下显示。
  var globalProxies = ['DIRECT', 'REJECT'];
  for (var i = 0; i < config['proxy-groups'].length; i++) {
    globalProxies.push(config['proxy-groups'][i].name);
  }
  config['proxy-groups'].push({
    name: 'GLOBAL',
    type: 'select',
    icon: ICON_BASE + 'Global.png',
    hidden: true,
    proxies: globalProxies,
    'include-all': true,
  });

  // rule-providers 深合并：保留订阅中已有的其他 provider
  config['rule-providers'] = Object.assign({}, config['rule-providers'], {
    Personal_Direct: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Personal_Direct.list',
      path: './ruleset/Personal_Direct.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Personal_Reject: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Personal_Reject.list',
      path: './ruleset/Personal_Reject.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Personal_Proxy: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Personal_Proxy.list',
      path: './ruleset/Personal_Proxy.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Cluster_Local: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Cluster_Local.list',
      path: './ruleset/Cluster_Local.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Region_CN: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Region_CN.list',
      path: './ruleset/Region_CN.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Cluster_Reject: {
      url: 'https://raw.githubusercontent.com/Cats-Team/AdRules/main/adrules.list',
      path: './ruleset/Cluster_Reject.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    'Cluster_CDN.DL-Global': {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Cluster_CDN.DL-Global.list',
      path: './ruleset/Cluster_CDN.DL-Global.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    'Site_bilibili-CN.HMT': {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_bilibili-CN.HMT.list',
      path: './ruleset/Site_bilibili-CN.HMT.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_IQ: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_IQ.list',
      path: './ruleset/Site_IQ.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_YouTube: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_YouTube.list',
      path: './ruleset/Site_YouTube.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_Netflix: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_Netflix.list',
      path: './ruleset/Site_Netflix.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    'Cluster_SNS-CN': {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Cluster_SNS-CN.list',
      path: './ruleset/Cluster_SNS-CN.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Cluster_AI: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Cluster_AI.list',
      path: './ruleset/Cluster_AI.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Cluster_Microsoft: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Cluster_Microsoft.list',
      path: './ruleset/Cluster_Microsoft.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_Amazon: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_Amazon.list',
      path: './ruleset/Site_Amazon.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    // 已停用：Site_WeTV / Site_Viki / Site_YOUKU
    Region_JP: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Region_JP.list',
      path: './ruleset/Region_JP.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Region_TW: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Region_TW.list',
      path: './ruleset/Region_TW.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Region_HK: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Region_HK.list',
      path: './ruleset/Region_HK.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Region_SG: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Region_SG.list',
      path: './ruleset/Region_SG.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_AbemaTV: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_AbemaTV.list',
      path: './ruleset/Site_AbemaTV.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_X: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_X.list',
      path: './ruleset/Site_X.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
    Site_Telegram: {
      url: 'https://raw.githubusercontent.com/haneoto/Dominator/master/Ruleset/Site_Telegram.list',
      path: './ruleset/Site_Telegram.list',
      behavior: 'classical',
      interval: 86400,
      format: 'text',
      type: 'http',
    },
  });

  config.rules = [
    // 个人置顶规则，方便增补修正：
    'RULE-SET,Personal_Direct,DIRECT',
    'RULE-SET,Personal_Reject,REJECT',
    'RULE-SET,Personal_Proxy,Proxies',
    // 拦截：
    'RULE-SET,Cluster_Reject,Reject',
    // https://github.com/Cats-Team/AdRules
    'GEOSITE,category-httpdns-cn,Reject',
    // https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geosite/classical/category-httpdns-cn.list
    // 直连：
    'RULE-SET,Cluster_Local,DIRECT',
    // Cluster_Local 规则来源：https://github.com/blackmatrix7/ios_rule_script/tree/master/rule/Clash/Lan
    'RULE-SET,Region_CN,DIRECT',
    // Region_CN 规则来源：
    // https://github.com/ConnersHua/RuleGo/blob/master/Surge/Ruleset/Direct.list
    // https://github.com/ConnersHua/RuleGo/blob/master/Surge/Ruleset/Direct%2B.list
    // 细分规则（“Region_XX”内为需要强制指定地区的网站）：
    'RULE-SET,Cluster_AI,AI',
    // https://raw.githubusercontent.com/ConnersHua/RuleGo/refs/heads/master/Surge/Ruleset/Extra/AI.list
    'RULE-SET,Cluster_Microsoft,Microsoft',
    // Cluster_Microsoft 规则来源：
    // https://ruleset.skk.moe/Clash/non_ip/microsoft_cdn.txt
    // https://ruleset.skk.moe/Clash/non_ip/microsoft.txt
    'RULE-SET,Cluster_CDN.DL-Global,CDN/DL-Global',
    // 走代理的静态 CDN 资源/文件下载链接域名，可用于低倍率节点或回避高倍率节点。
    // Cluster_CDN.DL-Global 规则来源：Sukka 的 CDN&Download 规则 + 个人补充
    // https://ruleset.skk.moe/Clash/domainset/cdn.txt
    // https://ruleset.skk.moe/Clash/non_ip/cdn.txt
    // https://ruleset.skk.moe/Clash/domainset/download.txt
    // https://ruleset.skk.moe/Clash/non_ip/download.txt
    'RULE-SET,Site_bilibili-CN.HMT,bilibili-CN/HMT',
    'RULE-SET,Site_IQ,IQ',
    'RULE-SET,Site_YouTube,YouTube',
    'RULE-SET,Site_Netflix,Netflix',
    'RULE-SET,Site_Amazon,Amazon',
    // 已停用：Site_WeTV / Site_Viki / Site_YOUKU
    'RULE-SET,Site_AbemaTV,ABEMA',
    'RULE-SET,Site_X,X',
    'RULE-SET,Site_Telegram,Telegram',
    'RULE-SET,Region_JP,JP',
    'RULE-SET,Region_TW,TW',
    'RULE-SET,Region_HK,HK',
    'RULE-SET,Region_SG,SG',
    'RULE-SET,Cluster_SNS-CN,SNS-CN',
    // Cluster_SNS-CN 规则来源：https://github.com/SunsetMkt/anti-ip-attribution/blob/main/generated/surge.list
    // 兜底规则组合：
    // 因为最后使用了 GeoIP 分流大陆网站，所以需要走代理的规则可尽量完善，避免不必要的 DNS 解析。
    // 未匹配规则的请求会先进行本地解析 DNS 查询 IP 是否匹配 GeoIP-CN，未命中时再走兜底策略 = 代理（走代理时由远程节点服务器进行 DNS 解析，与本地 DNS 设置无关）。
    // 注意上方的规则集中不应有未加 no-resolve 的 IP 类规则，否则会触发本地 DNS 解析。
    'GEOSITE,geolocation-cn,DIRECT',
    // 常见大陆站点域名，清单：https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geosite/classical/geolocation-cn.list
    // GEOSITE 规则为 Clash.Meta（mihomo）内核专属特性。此条规则可去除，交给后面的 GeoIP-CN 判断。
    'GEOSITE,tld-!cn,Proxies',
    // 非大陆顶级域名，清单：https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geosite/classical/tld-!cn.list
    'GEOSITE,geolocation-!cn,Proxies',
    // 常见非大陆站点域名，清单：https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geosite/classical/geolocation-!cn.list
    // 'GEOIP,CN,DIRECT,no-resolve',
    // GEOIP,CN 后面如果加上 no-resolve 只匹配纯 IP 请求，不解析域名。不加 no-resolve 会对域名解析后查询。
    // 如使用精简版 GeoIP-CN 数据库（https://github.com/Hackl0us/GeoIP2-CN），应确保配置和规则集中未使用其他 GeoIP 规则（如：geoip:telegram）。
    'GEOIP,CN,DIRECT',
    'MATCH,Proxies',
    // 兜底策略 = 代理
  ];

  return config;
}
