// Sparkle / Clash Party / FlClash 覆写脚本，兼容 mihomo / Concord 内核
// 节点域名解析：按订阅原始 hosts 改写节点 server（精确 > +. > . > *，支持链式映射），
// 丢弃指向本地 dns.listen 的代理 DNS，提取私有 DNS 写入 proxy-server-nameserver-policy，
// 并保留命中节点域名的 fake-ip-filter 条目。
// Sparkle / Clash Party 需在「应用设置」中关闭「接管 DNS 设置」（controlDns）、「接管域名嗅探设置」（controlSniff）
// 以及「接管 TUN 设置」（controlTun，若该版本提供），否则会覆盖本脚本的 dns / sniffer / tun 配置。

function main(config) {
  // 快照订阅原始 dns / hosts / proxies，供节点域名解析处理使用
  var originalDns = config.dns || {};
  var originalHosts = config.hosts || {};
  var originalProxies = Array.isArray(config.proxies) ? config.proxies : [];

  // DNS：整体替换订阅中的 dns 对象
  config.dns = {
    enable: true,
    ipv6: false,
    'enhanced-mode': 'fake-ip',
    // /15 比 /16 多一倍 fake-ip 池；改动会作废已持久化的 fake-ip 缓存（profile.store-fake-ip）
    'fake-ip-range': '198.18.0.1/15',
    'cache-algorithm': 'arc',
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
    'respect-rules': false,
    'direct-nameserver-follow-policy': true,
    'default-nameserver': [
      'quic://223.5.5.5:853#DIRECT',
      'tls://223.5.5.5:853#DIRECT',
      'tls://1.12.12.12:853#DIRECT',
    ],
    nameserver: [
      'https://1.1.1.1/dns-query#Proxies',
      'https://208.67.222.222/dns-query#Proxies',
    ],
    'proxy-server-nameserver': [
      'quic://223.5.5.5:853#DIRECT',
      'https://1.12.12.12/dns-query#DIRECT',
    ],
    'direct-nameserver': [
      'quic://223.6.6.6:853#DIRECT',
      'https://120.53.53.53/dns-query#DIRECT',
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

  // 过滤订阅混入的信息节点（剩余流量 / 套餐到期 / 官网 等）
  var usableProxies = filterJunkProxies(originalProxies);

  // 节点域名解析：处理订阅的本地 DNS 监听 / hosts 改写 / 私有 DNS
  applyNodeDomainDns(config, originalDns, originalHosts, usableProxies);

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

  // 内核通用参数（订阅一般不带，缺省值偏保守）
  config['unified-delay'] = true;
  config['tcp-concurrent'] = true;
  config['keep-alive-interval'] = 60;

  // profile 深合并：保留订阅 / 应用已有字段，只补持久化选项
  config.profile = Object.assign({}, config.profile, {
    'store-selected': true,
    'store-fake-ip': true,
  });

  // NTP：TUN 下系统时间漂移会导致 TLS 失败；write-to-system: false 不改系统时间
  config.ntp = {
    enable: true,
    'write-to-system': false,
    server: 'ntp.aliyun.com',
    port: 123,
    interval: 360,
  };

  // TUN 参数深合并：enable 交给应用的 TUN 开关，脚本只调参数。
  // stack: mips 是 mihomo 自研栈（需较新内核，加载报错就改回 gvisor 或 mixed）；
  // congestion-controller 仅 stack: mips 生效（cubic / reno / bbr / bbr3）；
  // auto-redirect 仅 Linux 支持，这里不设。
  config.tun = Object.assign({}, config.tun, {
    stack: 'mips',
    'congestion-controller': 'bbr3',
    'auto-route': true,
    'auto-detect-interface': true,
    'strict-route': true,
    'dns-hijack': ['any:53', 'tcp://any:53'],
  });

  // 平时只用系统代理不用管 fake-ip 方面的设置，fake-ip 作用于 TUN（虚拟网卡）模式。

  // 代理组图标：Koolson/Qure 彩色图标集（FlClash / Sparkle 的 icon 字段接受图片 URL）
  var ICON_BASE = 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/';

  // 策略组通用字段（mihomo）：
  // url / timeout：组内节点测速目标与单次超时；max-failed-times：连续失败多少次后标记异常；
  // empty-fallback：include-all + filter 匹配不到节点（或过滤后为空）时的兜底，
  // 只能填单个 proxy 名（REJECT / DIRECT 等），不能填策略组；不填时内核缺省为 COMPATIBLE。
  var TEST_URL = 'https://captive.apple.com';
  var EXCLUDE_TYPE = 'direct|reject|rejectdrop|pass|rematch|dns|compatible';

  function selectGroup(name, icon, extra) {
    var group = {
      name: name,
      type: 'select',
      url: TEST_URL,
      timeout: 5000,
      'max-failed-times': 3,
      'empty-fallback': 'REJECT',
      icon: ICON_BASE + icon,
    };
    if (extra) {
      for (var key in extra) {
        if (Object.prototype.hasOwnProperty.call(extra, key)) group[key] = extra[key];
      }
    }
    return group;
  }

  // url-test 自动选择组：lazy 只在被使用时测速，tolerance 抑制延迟抖动导致的频繁切换
  function autoGroup(name, icon, filter, excludeFilter) {
    var group = {
      name: name,
      type: 'url-test',
      url: TEST_URL,
      interval: 600,
      timeout: 5000,
      lazy: true,
      tolerance: 30,
      'max-failed-times': 3,
      'empty-fallback': 'REJECT',
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
      hidden: true,
      icon: ICON_BASE + icon,
    };
    if (filter) group.filter = filter;
    if (excludeFilter) group['exclude-filter'] = excludeFilter;
    return group;
  }

  // 地区 / 倍率 / 家宽过滤正则（mihomo 侧由 regexp2 解析，支持 (?i) 与环视）
  var EXCLUDE_XSUS = '(?i)XSUS';
  var FILTER_JP = '(?i)日本|川日|东京|大阪|泉日|埼玉|沪日|深日|JP|Japan';
  var FILTER_TW = '(?i)台|新北|彰化|TW|Taiwan';
  var FILTER_HK = '(?i)港|HK|hk|Hong Kong|HongKong|hongkong';
  var FILTER_SG = '(?i)新加坡|坡|狮城|SG|Singapore';
  var FILTER_US =
    '(?i)美|波特兰|达拉斯|俄勒冈|凤凰城|费利蒙|硅谷|拉斯维加斯|洛杉矶|圣何塞|圣克拉拉|西雅图|芝加哥|US|United States';
  var EXCLUDE_US = '(?i)XSUS|Telus|ATPlus';
  // 倍率 / 家宽分类（借自 AIsouler/MyClash）：
  // low 先排除「剩|期」信息行与「客户端|软件|下载」类名称；high 匹配 2x 及以上；home 匹配家宽 / 原生 IP
  var FILTER_LOW =
    '(?i)(^(?!.*(?:剩|期)).*(?:(?<![\\d.])0(\\.[0-5]|[*×✕✖⨯⨉x倍]))|(?:[*×✕✖⨯⨉x]0(?:\\s|$))|^(?!.*(?:客户端|软件)).*下载|低倍|实验性|(?<![A-Za-z])free(?![A-Za-z]))';
  var FILTER_HIGH =
    '(?i)(?:[*×✕✖⨯⨉x](?:[2-9]\\d*|[1-9]\\d+)(?:\\.\\d+)?)|(?:(?<![\\d.])(?:[2-9]\\d*|[1-9]\\d+)(?:\\.\\d+)?(?:倍|[*×✕✖⨯⨉x]))';
  var FILTER_HOME = '(?i)(家宽|住宅|原生\\s*IP|家庭宽带|\\bISP\\b|\\bRES\\b|residential)';

  config['proxy-groups'] = [
    // 节点选择：
    selectGroup('Proxies', 'Proxy.png', {
      proxies: ['Low-rate', 'JP', 'TW', 'HK', 'SG', 'US', 'Low-multiplier', 'High-multiplier', 'Home-IP'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    // 常用切换分组：
    selectGroup('CDN/DL-Global', 'Download.png', {
      proxies: ['Low-rate', 'Low-multiplier', 'Proxies', 'PASS', 'DIRECT', 'JP', 'US', 'TW', 'HK', 'SG'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('bilibili-CN/HMT', 'bilibili.png', {
      proxies: ['DIRECT', 'TW', 'HK', 'PASS'],
      'include-all': true,
      filter: '(?i)澳门|Macao|MO',
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('IQ', 'iQIYI.png', {
      proxies: ['TW', 'SG', 'HK'],
      'include-all': true,
      filter:
        '(?i)越南|Vietnam|泰国|Thailand|印度尼西亚|Indonesia|菲律宾|Philippines|马来西亚|Malaysia|文莱|Brunei|柬埔寨|Kampuchea|老挝|Laos|缅甸|Burma',
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('YouTube', 'YouTube.png', {
      proxies: ['Proxies', 'Low-rate', 'JP', 'TW', 'HK', 'SG', 'US'],
    }),
    selectGroup('SNS-CN', 'Domestic.png', {
      proxies: ['DIRECT', 'Proxies', 'JP', 'TW', 'HK', 'SG', 'US'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('Low-rate', 'Speedtest.png', {
      'include-all': true,
      filter: '(?i)X]',
      'exclude-filter': EXCLUDE_XSUS,
      'exclude-type': EXCLUDE_TYPE,
    }),
    // 倍率 / 家宽分类组（按节点名解析，不依赖订阅命名约定）：
    selectGroup('Low-multiplier', 'Available.png', {
      'include-all': true,
      filter: FILTER_LOW,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('High-multiplier', 'Airport.png', {
      'include-all': true,
      filter: FILTER_HIGH,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('Home-IP', 'Home.png', {
      'include-all': true,
      filter: FILTER_HOME,
      'exclude-type': EXCLUDE_TYPE,
    }),
    // 地区节点选择：每个地区一个 select，首个成员是该地区的 url-test 自动选择组（hidden），
    // 既能让该地区自动选最快，也能手动指定节点。
    autoGroup('JP-自动选择', 'Japan.png', FILTER_JP, EXCLUDE_XSUS),
    selectGroup('JP', 'Japan.png', {
      'include-all': true,
      filter: FILTER_JP,
      'exclude-filter': EXCLUDE_XSUS,
      'exclude-type': EXCLUDE_TYPE,
      proxies: ['JP-自动选择'],
    }),
    autoGroup('TW-自动选择', 'Taiwan.png', FILTER_TW, EXCLUDE_XSUS),
    selectGroup('TW', 'Taiwan.png', {
      'include-all': true,
      filter: FILTER_TW,
      'exclude-filter': EXCLUDE_XSUS,
      'exclude-type': EXCLUDE_TYPE,
      proxies: ['TW-自动选择'],
    }),
    autoGroup('HK-自动选择', 'Hong_Kong.png', FILTER_HK, EXCLUDE_XSUS),
    selectGroup('HK', 'Hong_Kong.png', {
      'include-all': true,
      filter: FILTER_HK,
      'exclude-filter': EXCLUDE_XSUS,
      'exclude-type': EXCLUDE_TYPE,
      proxies: ['HK-自动选择'],
    }),
    autoGroup('SG-自动选择', 'Singapore.png', FILTER_SG, EXCLUDE_XSUS),
    selectGroup('SG', 'Singapore.png', {
      'include-all': true,
      filter: FILTER_SG,
      'exclude-filter': EXCLUDE_XSUS,
      'exclude-type': EXCLUDE_TYPE,
      proxies: ['SG-自动选择'],
    }),
    autoGroup('US-自动选择', 'United_States.png', FILTER_US, EXCLUDE_US),
    selectGroup('US', 'United_States.png', {
      'include-all': true,
      filter: FILTER_US,
      'exclude-filter': EXCLUDE_US,
      'exclude-type': EXCLUDE_TYPE,
      proxies: ['US-自动选择'],
    }),
    // 不常用切换分组：
    selectGroup('AI', 'AI.png', {
      proxies: ['US', 'JP', 'TW', 'HK', 'SG', 'Proxies', 'Home-IP'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('Microsoft', 'Microsoft.png', {
      proxies: ['DIRECT', 'Proxies', 'JP', 'US', 'HK', 'TW', 'SG'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('Amazon', 'Amazon.png', {
      proxies: ['Proxies', 'JP', 'US', 'HK', 'TW', 'SG', 'Home-IP'],
    }),
    selectGroup('Netflix', 'Netflix.png', {
      proxies: ['Proxies', 'JP', 'TW', 'HK', 'SG', 'US', 'Home-IP'],
    }),
    // 已停用：WeTV / Viki / YOUKU
    selectGroup('ABEMA', 'AbemaTV.png', {
      proxies: ['Proxies', 'JP'],
      'include-all': true,
      filter: FILTER_JP,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('X', 'X.png', {
      proxies: ['Proxies', 'JP', 'TW', 'HK', 'US', 'SG'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('Telegram', 'Telegram.png', {
      proxies: ['Proxies', 'SG', 'JP', 'TW', 'HK', 'US'],
      'include-all': true,
      'exclude-type': EXCLUDE_TYPE,
    }),
    selectGroup('Reject', 'Reject.png', {
      proxies: ['REJECT', 'PASS'],
      // PASS 为跳过策略，忽略本项规则继续向下查询。Clash.Meta（mihomo）内核专属特性。
    }),
  ];

  // GLOBAL：替代内核内置 GLOBAL 以设置图标；成员由上方分组自动生成，增删分组无需手动同步。
  // hidden: true 使规则模式下隐藏，仅在全局模式下显示。
  var globalProxies = ['DIRECT', 'REJECT'];
  for (var i = 0; i < config['proxy-groups'].length; i++) {
    globalProxies.push(config['proxy-groups'][i].name);
  }
  config['proxy-groups'].push(
    selectGroup('GLOBAL', 'Global.png', {
      hidden: true,
      proxies: globalProxies,
      'include-all': true,
    })
  );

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
    // mihomo 的 match() 在「命中规则但末端节点不支持 UDP」时会 continue 到下一条规则，
    // 全部落空后返回 DIRECT；这里把落空的 UDP 直接拒绝，避免静默直连。
    // REJECT 的 SupportUDP 为 true 且 ListenPacketContext 立即返回空包，应用可马上回落 TCP。
    'NETWORK,UDP,REJECT',
  ];

  return config;
}

// --- 订阅信息节点过滤 ---

// 借自 AIsouler/MyClash 的 global_exclude_filter：订阅常在 proxies 里混入「剩余流量 / 套餐到期 / 官网」
// 等信息节点，它们会出现在 include-all 组里，还可能被地区 filter 误命中（推广文案带地名）。
// 注意 @ 与 \.com 偏宽（少数订阅用 @ 分隔节点名），若误杀节点从正则里删掉这两项即可。
// 只处理 config.proxies；若订阅用 proxy-providers 提供节点，这里不生效。
var JUNK_NODE_PATTERN =
  /(群|返利|循环|官网|客服|网站|网址|获取|订阅|流量|到期|机场|下次|版本|官址|过期|已用|联系|邮箱|工单|贩卖|通知|倒卖|防止|地址|电报|频道|无法|说明|提示|访问|支持|教程|关注|更新|作者|加入|超时|收藏|优惠|福利|邀请|好友|失联|选择|剩余|公益|发布|DIZTNA|通路|登录|定时|渠道|牢记|永久|余额|阁下|本站|刷新|导航|建议|重置|以下|过滤|⚠️|@|t\.me\/\+|\bexpire\b|\bhttps?:\/\/|\.com|\btraffic\b)/i;

function filterJunkProxies(proxies) {
  if (!Array.isArray(proxies) || proxies.length === 0) return proxies;
  var kept = [];
  for (var i = 0; i < proxies.length; i++) {
    var proxy = proxies[i];
    if (proxy && typeof proxy.name === 'string' && JUNK_NODE_PATTERN.test(proxy.name)) continue;
    kept.push(proxy);
  }
  // 全部命中（异常订阅）时回退原列表，避免把节点清空
  return kept.length > 0 ? kept : proxies;
}

// --- 节点域名解析处理（移植自 AIsouler/MyClash 的 DNS 与 hosts 处理流程） ---

function objectEntries(obj) {
  var result = [];
  if (!obj || typeof obj !== 'object') return result;
  var keys = Object.keys(obj);
  for (var i = 0; i < keys.length; i++) result.push([keys[i], obj[keys[i]]]);
  return result;
}

// 常见公共 DNS IP 列表（IPv6 经 canonicalIp 归一化后匹配）
var commonDnsIps = Object.create(null);
(function () {
  var list = [
    // 国内
    '223.5.5.5',
    '223.6.6.6',
    '2400:3200::1',
    '2400:3200:baba::1',
    '119.29.29.29',
    '119.28.28.28',
    '182.254.116.116',
    '182.254.118.118',
    '1.12.12.12',
    '120.53.53.53',
    '2402:4e00::',
    '2402:4e00:1::',
    '114.114.114.114',
    '114.114.115.115',
    '114.114.114.119',
    '114.114.115.119',
    '114.114.114.110',
    '114.114.115.110',
    '180.76.76.76',
    '2400:da00::6666',
    '1.2.4.8',
    '210.2.4.8',
    '2001:dc7:1000::1',
    '101.226.4.6',
    '218.30.118.6',
    '123.125.81.6',
    '140.207.198.6',
    '2400:8800:1::6',
    '2400:8800:2::6',
    '180.184.1.1',
    '180.184.2.2',
    '117.50.11.11',
    '117.50.22.22',
    '52.80.66.66',
    '117.50.10.10',
    '52.80.52.52',
    '117.50.60.30',
    '52.80.60.30',
    '2400:7fc0:849e:200::4',
    '2404:c2c0:85d8:901::4',
    '2400:7fc0:849e:200::8',
    '2404:c2c0:85d8:901::8',
    '101.6.6.6',
    '2001:da8::666',
    '240c::6666',
    '240c::6644',
    '202.141.162.123',
    '202.141.178.13',
    '101.101.101.101',
    '101.102.103.104',
    '2001:de4::101',
    '2001:de4::102',
    // 国外
    '1.1.1.1',
    '1.0.0.1',
    '1.1.1.2',
    '1.0.0.2',
    '1.1.1.3',
    '1.0.0.3',
    '2606:4700:4700::1111',
    '2606:4700:4700::1001',
    '2606:4700:4700::1112',
    '2606:4700:4700::1002',
    '2606:4700:4700::1113',
    '2606:4700:4700::1003',
    '8.8.8.8',
    '8.8.4.4',
    '2001:4860:4860::8888',
    '2001:4860:4860::8844',
    '2001:4860:4860::6464',
    '2001:4860:4860::64',
    '9.9.9.9',
    '9.9.9.10',
    '9.9.9.11',
    '149.112.112.9',
    '149.112.112.10',
    '149.112.112.11',
    '149.112.112.112',
    '2620:fe::fe',
    '2620:fe::9',
    '2620:fe::10',
    '2620:fe::11',
    '208.67.222.222',
    '208.67.220.220',
    '208.67.222.123',
    '208.67.220.123',
    '146.112.41.2',
    '146.112.41.3',
    '146.112.41.4',
    '146.112.41.5',
    '2620:119:35::35',
    '2620:119:53::53',
    '2620:119:35::123',
    '2620:119:53::123',
    '2620:119:fc::2',
    '2620:119:fc::3',
    '2620:119:fc::4',
    '2620:119:fc::5',
    '2620:0:ccc::2',
    '2620:0:ccd::2',
    '94.140.14.14',
    '94.140.15.15',
    '94.140.14.15',
    '94.140.15.16',
    '94.140.14.140',
    '94.140.14.141',
    '2a10:50c0::ad1:ff',
    '2a10:50c0::ad2:ff',
    '2a10:50c0::bad1:ff',
    '2a10:50c0::bad2:ff',
    '2a10:50c0::1:ff',
    '2a10:50c0::2:ff',
    '76.76.2.0',
    '76.76.2.1',
    '76.76.2.2',
    '76.76.2.3',
    '76.76.2.4',
    '76.76.2.5',
    '76.76.2.11',
    '76.76.10.0',
    '76.76.10.1',
    '76.76.10.2',
    '76.76.10.3',
    '76.76.10.4',
    '76.76.10.5',
    '76.76.10.11',
    '76.76.19.19',
    '76.223.122.150',
    '2606:1a40::',
    '2606:1a40::1',
    '2606:1a40::2',
    '2606:1a40::3',
    '2606:1a40::4',
    '2606:1a40::5',
    '2606:1a40::11',
    '2606:1a40:1::',
    '2606:1a40:1::1',
    '2606:1a40:1::2',
    '2606:1a40:1::3',
    '2606:1a40:1::4',
    '2606:1a40:1::5',
    '2606:1a40:1::11',
    '185.228.168.9',
    '185.228.169.9',
    '185.228.168.10',
    '185.228.169.11',
    '185.228.168.168',
    '185.228.169.168',
    '2a0d:2a00:1::',
    '2a0d:2a00:1::1',
    '2a0d:2a00:1::2',
    '2a0d:2a00:2::',
    '2a0d:2a00:2::1',
    '2a0d:2a00:2::2',
    '77.88.8.8',
    '77.88.8.1',
    '77.88.8.88',
    '77.88.8.2',
    '77.88.8.7',
    '77.88.8.3',
    '2a02:6b8::feed:0ff',
    '2a02:6b8:0:1::feed:0ff',
    '2a02:6b8::feed:bad',
    '2a02:6b8:0:1::feed:bad',
    '2a02:6b8::feed:a11',
    '2a02:6b8:0:1::feed:a11',
    '156.154.70.1',
    '156.154.71.1',
    '156.154.70.2',
    '156.154.71.2',
    '2610:a1:1018::1',
    '2610:a1:1019::1',
    '194.242.2.2',
    '194.242.2.3',
    '194.242.2.4',
    '194.242.2.5',
    '194.242.2.6',
    '194.242.2.9',
    '2a07:e340::2',
    '2a07:e340::3',
    '2a07:e340::4',
    '2a07:e340::5',
    '2a07:e340::6',
    '2a07:e340::9',
    '74.82.42.42',
    '2001:470:20::2',
    '185.222.222.222',
    '45.11.45.11',
    '2a09::',
    '2a11::',
    '4.2.2.1',
    '4.2.2.2',
    '4.2.2.3',
    '4.2.2.4',
    '4.2.2.5',
    '4.2.2.6',
    '8.26.56.26',
    '8.20.247.20',
    '64.6.64.6',
    '64.6.65.6',
    '216.146.35.35',
    '216.146.36.36',
  ];
  for (var i = 0; i < list.length; i++) commonDnsIps[canonicalIp(list[i])] = true;
})();

// 公共 DNS 域名关键字；host 包含任一关键字即视为公共 DNS
var commonDnsKeywords = [
  'alidns',
  'doh.pub',
  'dot.pub',
  'dns.pub',
  'dnspod',
  'dns.baidu',
  'cnnic',
  'doh.360',
  'dot.360',
  'dns.360',
  'onedns.net',
  'quad101',
  'twnic',
  'dns.cloudflare',
  'cloudflare-dns',
  'one.one.one.one',
  'dns.google',
  'quad9',
  'opendns',
  'adguard',
  'controld',
  'cleanbrowsing',
  'yandex',
  'mullvad',
  'ordns.he.net',
  'dns.sb',
  'doh.sb',
  'comodo',
  'nextdns',
  'dns.apple',
];

function isCommonDnsKeyword(host) {
  for (var i = 0; i < commonDnsKeywords.length; i++) {
    if (host.indexOf(commonDnsKeywords[i]) !== -1) return true;
  }
  return false;
}

function canonicalIp(ip) {
  if (typeof ip !== 'string' || ip.indexOf(':') === -1) return ip;
  var halves = ip.trim().toLowerCase().split('::');
  if (halves.length > 2) return ip;
  var head = halves[0] ? halves[0].split(':') : [];
  var tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  var fill = 8 - head.length - tail.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return ip;
  var groups = head.slice();
  if (halves.length === 2) {
    for (var f = 0; f < fill; f++) groups.push('0');
  }
  groups = groups.concat(tail);
  for (var i = 0; i < groups.length; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return ip;
  }
  var parts = [];
  for (i = 0; i < groups.length; i++) parts.push(parseInt(groups[i], 16).toString(16));
  var bestStart = -1;
  var bestLength = 1;
  for (var j = 0; j < 8; ) {
    if (parts[j] !== '0') {
      j++;
      continue;
    }
    var end = j;
    while (end < 8 && parts[end] === '0') end++;
    if (end - j > bestLength) {
      bestStart = j;
      bestLength = end - j;
    }
    j = end;
  }
  if (bestStart < 0) return parts.join(':');
  return parts.slice(0, bestStart).join(':') + '::' + parts.slice(bestStart + bestLength).join(':');
}

function isIpAddress(server) {
  if (typeof server !== 'string') return false;
  var value = server.trim();
  if (value.length === 0) return false;
  function isIpv4(str) {
    var octets = str.split('.');
    if (octets.length !== 4) return false;
    for (var i = 0; i < octets.length; i++) {
      if (!/^(?:0|[1-9]\d{0,2})$/.test(octets[i]) || Number(octets[i]) > 255) return false;
    }
    return true;
  }
  if (isIpv4(value)) return true;
  var candidate = value;
  if (candidate.charAt(0) === '[' && candidate.charAt(candidate.length - 1) === ']') {
    candidate = candidate.slice(1, -1);
  }
  var zoneIndex = candidate.indexOf('%');
  if (zoneIndex !== -1) {
    var zone = candidate.slice(zoneIndex + 1);
    if (zone.length === 0 || /[\s%]/.test(zone)) return false;
    candidate = candidate.slice(0, zoneIndex);
  }
  if (candidate.indexOf(':') === -1) return false;
  var sections = candidate.split('::');
  if (sections.length > 2) return false;
  function countGroups(section, allowIpv4Tail) {
    if (section.length === 0) return 0;
    var tokens = section.split(':');
    var groups = 0;
    for (var i = 0; i < tokens.length; i++) {
      var token = tokens[i];
      if (i === tokens.length - 1 && allowIpv4Tail && token.indexOf('.') !== -1) {
        if (!isIpv4(token)) return null;
        groups += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(token)) {
        groups += 1;
      } else {
        return null;
      }
    }
    return groups;
  }
  if (sections.length === 2) {
    var headGroups = countGroups(sections[0], false);
    var tailGroups = countGroups(sections[1], true);
    return headGroups !== null && tailGroups !== null && headGroups + tailGroups <= 7;
  }
  return countGroups(candidate, true) === 8;
}

function parseDnsAddress(dns) {
  var value = String(dns == null ? '' : dns)
    .trim()
    .toLowerCase()
    .split('#')[0]
    .trim();
  if (value.length === 0) return { host: '', port: '' };
  var schemeMatch = value.match(/^([a-z][a-z0-9+.-]*):\/\//);
  var rest = (schemeMatch ? value.slice(schemeMatch[0].length) : value).split(/[/?]/)[0];
  rest = rest.slice(rest.lastIndexOf('@') + 1);
  if (rest.length === 0) return { host: '', port: '' };
  var bracketed = rest.match(/^\[([^\]]*)\](?::(\d+))?$/);
  if (bracketed) return { host: canonicalIp(bracketed[1]), port: bracketed[2] || '53' };
  if (rest.indexOf(':') === rest.lastIndexOf(':')) {
    var parts = rest.split(':');
    return { host: canonicalIp(parts[0]), port: parts[1] || '53' };
  }
  return { host: canonicalIp(rest), port: '53' };
}

function parseListenValue(listenValue) {
  if (typeof listenValue !== 'string') return { host: '', port: '' };
  var value = listenValue.trim().toLowerCase();
  if (value.length === 0) return { host: '', port: '' };
  var match = value.match(/^(?:\[([^\]]*)\]|([^:\]]*))(?::(\d+))?$/);
  if (!match) return { host: '', port: '' };
  return { host: canonicalIp((match[1] != null ? match[1] : match[2] || '').trim()), port: match[3] || '' };
}

function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  if (host === 'localhost') return true;
  function isLoopbackIpv4(address) {
    return address.indexOf('127.') === 0 && isIpAddress(address);
  }
  if (isLoopbackIpv4(host)) return true;
  if (host.indexOf(':') === -1) return false;
  var zoneIndex = host.indexOf('%');
  if (zoneIndex !== -1) {
    if (zoneIndex === host.length - 1) return false;
    host = host.slice(0, zoneIndex);
  }
  var lastColon = host.lastIndexOf(':');
  var tail = host.slice(lastColon + 1);
  var normalized = host;
  if (tail.indexOf('.') !== -1) {
    if (!isLoopbackIpv4(tail)) return false;
    var octets = tail.split('.').map(Number);
    var hexTail = ((octets[0] << 8) | octets[1]).toString(16) + ':' + ((octets[2] << 8) | octets[3]).toString(16);
    normalized = host.slice(0, lastColon + 1) + hexTail;
  }
  normalized = canonicalIp(normalized);
  return normalized === '::1' || /^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(normalized);
}

function isLocalListenTarget(target, listen) {
  if (!listen || listen.port.length === 0) return false;
  if (target.host.length === 0 || target.port !== listen.port) return false;
  if (target.host === listen.host) return true;
  var listenHost = listen.host;
  return (
    isLoopbackHost(target.host) &&
    (listenHost.length === 0 || listenHost === '0.0.0.0' || listenHost === '::' || isLoopbackHost(listenHost))
  );
}

function isSingleLocalListenDns(dnsValue, listen) {
  var dnsList = toNonEmptyList(dnsValue);
  if (dnsList.length !== 1) return false;
  return isLocalListenTarget(parseDnsAddress(dnsList[0]), listen);
}

function toNonEmptyList(raw) {
  var list = Array.isArray(raw) ? raw : raw === undefined || raw === null ? [] : [raw];
  var result = [];
  for (var i = 0; i < list.length; i++) {
    var value = list[i];
    if (String(value == null ? '' : value).trim() !== '') {
      result.push(typeof value === 'string' ? value.trim() : value);
    }
  }
  return result;
}

function stripDnsSuffix(dns) {
  var value = String(dns);
  var hashIndex = value.indexOf('#');
  if (hashIndex === -1) return value;
  var prefix = value.slice(0, hashIndex).trim();
  if (prefix.length === 0) return '';
  var suffix = value.slice(hashIndex + 1).toLowerCase().trim();
  if (suffix.indexOf('direct') !== -1 || suffix.indexOf('直连') !== -1) return prefix + '#DIRECT';
  return prefix;
}

function normalizeDnsList(dnsValue) {
  var list = toNonEmptyList(dnsValue);
  var result = [];
  for (var i = 0; i < list.length; i++) {
    var dns = stripDnsSuffix(list[i]);
    if (dns.length > 0) result.push(dns);
  }
  return result;
}

function shouldFilterDns(dns, listen) {
  var value = String(dns == null ? '' : dns)
    .trim()
    .toLowerCase();
  if (value.length === 0) return false;
  if (value === 'system' || value === 'system://') return true;
  var target = parseDnsAddress(value);
  if (isLoopbackHost(target.host) || isLocalListenTarget(target, listen)) return true;
  return (
    target.host.length > 0 &&
    (commonDnsIps[target.host] === true || isCommonDnsKeyword(target.host))
  );
}

function hostSpecificity(pattern) {
  if (pattern.indexOf('+.') === 0) return 2;
  if (pattern.indexOf('.') === 0) return 1;
  if (pattern.indexOf('*') !== -1) return 0;
  return 3;
}

function matchDomainPattern(pattern, domains) {
  pattern = String(pattern).toLowerCase();
  var domainList = [];
  if (typeof domains === 'string') {
    domainList.push(domains.toLowerCase());
  } else if (domains && typeof domains.length === 'number') {
    for (var d = 0; d < domains.length; d++) domainList.push(String(domains[d]).toLowerCase());
  }
  if (pattern.indexOf('*') === -1 && pattern.indexOf('+.') !== 0 && pattern.indexOf('.') !== 0) {
    for (var i = 0; i < domainList.length; i++) {
      if (domainList[i] === pattern) return true;
    }
    return false;
  }
  if (pattern.indexOf('+.') === 0) {
    var suffix = pattern.slice(2);
    var dotted = '.' + suffix;
    for (var j = 0; j < domainList.length; j++) {
      var domain = domainList[j];
      if (domain === suffix || domain.slice(-dotted.length) === dotted) return true;
    }
    return false;
  }
  if (pattern.indexOf('.') === 0) {
    var suffix2 = pattern.slice(1);
    var dotted2 = '.' + suffix2;
    for (var k = 0; k < domainList.length; k++) {
      var domain2 = domainList[k];
      if (domain2 !== suffix2 && domain2.slice(-dotted2.length) === dotted2) return true;
    }
    return false;
  }
  var patternParts = pattern.split('.');
  for (var m = 0; m < domainList.length; m++) {
    var domainParts = domainList[m].split('.');
    if (patternParts.length !== domainParts.length) continue;
    var matched = true;
    for (var p = 0; p < patternParts.length; p++) {
      if (patternParts[p] !== '*' && patternParts[p] !== domainParts[p]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

function createDomainMatcher(domains) {
  var exact = Object.create(null);
  var suffixes = Object.create(null);
  var properSuffixes = Object.create(null);
  var splitDomains = [];
  var list = [];
  if (typeof domains === 'string') list = [domains];
  else if (Array.isArray(domains)) list = domains;
  else if (domains && typeof domains === 'object') list = Object.keys(domains);
  for (var i = 0; i < list.length; i++) {
    var domain = String(list[i]).toLowerCase();
    if (exact[domain]) continue;
    exact[domain] = true;
    var parts = domain.split('.');
    splitDomains.push(parts);
    suffixes[domain] = true;
    for (var j = 1; j < parts.length; j++) {
      var suffix = parts.slice(j).join('.');
      suffixes[suffix] = true;
      properSuffixes[suffix] = true;
    }
  }
  var wildcardIndex = null;
  function candidatesOf(key) {
    if (!wildcardIndex) {
      wildcardIndex = Object.create(null);
      for (var a = 0; a < splitDomains.length; a++) {
        var parts = splitDomains[a];
        for (var b = 0; b <= parts.length; b++) {
          var indexKey = parts.length + ':' + parts.slice(b).join('.');
          if (!wildcardIndex[indexKey]) wildcardIndex[indexKey] = [];
          wildcardIndex[indexKey].push(parts);
        }
      }
    }
    return wildcardIndex[key] || [];
  }
  return function (rawPattern) {
    var pattern = String(rawPattern).toLowerCase();
    if (pattern.indexOf('+.') === 0) return suffixes[pattern.slice(2)] === true;
    if (pattern.indexOf('.') === 0) return properSuffixes[pattern.slice(1)] === true;
    if (pattern.indexOf('*') === -1) return exact[pattern] === true;
    var patternParts = pattern.split('.');
    var lastStar = patternParts.lastIndexOf('*');
    var key = patternParts.length + ':' + patternParts.slice(lastStar + 1).join('.');
    var candidates = candidatesOf(key);
    for (var c = 0; c < candidates.length; c++) {
      var parts = candidates[c];
      var matched = true;
      for (var p = 0; p < patternParts.length; p++) {
        if (patternParts[p] !== '*' && patternParts[p] !== parts[p]) {
          matched = false;
          break;
        }
      }
      if (matched) return true;
    }
    return false;
  };
}

function createHostFinder(hostEntries) {
  var exact = Object.create(null);
  var plus = Object.create(null);
  var dot = Object.create(null);
  var wildcards = [];
  for (var i = 0; i < hostEntries.length; i++) {
    var entry = hostEntries[i];
    var pattern = String(entry[0]).toLowerCase();
    var level = hostSpecificity(pattern);
    if (level === 0) {
      wildcards.push(entry);
      continue;
    }
    var map;
    var key;
    if (level === 3) {
      map = exact;
      key = pattern;
    } else if (level === 2) {
      map = plus;
      key = pattern.slice(2);
    } else {
      map = dot;
      key = pattern.slice(1);
    }
    if (!map[key]) map[key] = { entry: entry, index: i };
  }
  function firstOf(map, keys) {
    var found = null;
    for (var k = 0; k < keys.length; k++) {
      var item = map[keys[k]];
      if (item && (!found || item.index < found.index)) found = item;
    }
    return found ? found.entry : null;
  }
  return function (domain) {
    var exactEntry = exact[domain];
    if (exactEntry) return exactEntry.entry;
    var parts = domain.split('.');
    var suffixes = [];
    for (var s = 0; s < parts.length; s++) suffixes.push(parts.slice(s).join('.'));
    var found = firstOf(plus, suffixes);
    if (found) return found;
    found = firstOf(dot, suffixes.slice(1));
    if (found) return found;
    for (var w = 0; w < wildcards.length; w++) {
      if (matchDomainPattern(wildcards[w][0], domain)) return wildcards[w];
    }
    return null;
  };
}

function applyHostsToProxies(proxies, hosts) {
  if (!hosts || typeof hosts !== 'object') return proxies;
  var entries = [];
  var hostEntries = objectEntries(hosts);
  for (var e = 0; e < hostEntries.length; e++) {
    var key = hostEntries[e][0];
    var value = hostEntries[e][1];
    if ((typeof value === 'string' && value.length > 0) || (Array.isArray(value) && value.length > 0)) {
      entries.push([key, value]);
    }
  }
  entries.sort(function (a, b) {
    return hostSpecificity(b[0]) - hostSpecificity(a[0]);
  });
  if (entries.length === 0) return proxies;
  function targetOf(value) {
    if (Array.isArray(value)) {
      for (var i = 0; i < value.length; i++) {
        if (typeof value[i] === 'string' && value[i].length > 0) return value[i];
      }
      return null;
    }
    return typeof value === 'string' && value.length > 0 ? value : null;
  }
  var findHost = createHostFinder(entries);
  var resolveCache = Object.create(null);
  function resolve(server) {
    if (Object.prototype.hasOwnProperty.call(resolveCache, server)) return resolveCache[server];
    var seen = Object.create(null);
    var current = server.toLowerCase();
    var result = server;
    while (!seen[current]) {
      seen[current] = true;
      var entry = findHost(current);
      var target = entry && targetOf(entry[1]);
      if (!target) break;
      result = target;
      current = target.toLowerCase();
    }
    resolveCache[server] = result;
    return result;
  }
  var mapped = [];
  for (var p = 0; p < proxies.length; p++) {
    var proxy = proxies[p];
    if (!proxy || typeof proxy !== 'object' || typeof proxy.server !== 'string') {
      mapped.push(proxy);
      continue;
    }
    var server = resolve(proxy.server);
    if (server === proxy.server) {
      mapped.push(proxy);
      continue;
    }
    var copy = Object.assign({}, proxy);
    copy.server = server;
    mapped.push(copy);
  }
  return mapped;
}

function collectProxyDomains(proxies) {
  var result = [];
  var seen = Object.create(null);
  for (var i = 0; i < proxies.length; i++) {
    var proxy = proxies[i];
    if (!proxy || typeof proxy.server !== 'string') continue;
    var server = proxy.server.toLowerCase();
    if (isIpAddress(server) || seen[server]) continue;
    seen[server] = true;
    result.push(server);
  }
  return result;
}

function simplifyDomainPolicy(policy) {
  var result = {};
  var patternKeys = Object.create(null);
  var root = { suffix: '', depth: 0, tld: '', leaf: null, children: Object.create(null) };
  var policyKeys = Object.keys(policy);
  for (var k = 0; k < policyKeys.length; k++) {
    var domain = policyKeys[k];
    var dns = policy[domain];
    if (domain.indexOf('+.') === 0 || domain.indexOf('.') === 0 || domain.indexOf('*') !== -1) {
      patternKeys[domain] = true;
      result[domain] = dns;
      continue;
    }
    var dnsKey = JSON.stringify(Array.isArray(dns) ? dns.slice().sort() : dns);
    var labels = domain.split('.');
    var node = root;
    for (var i = labels.length - 1; i >= 0; i--) {
      var label = labels[i];
      var child = node.children[label];
      if (!child) {
        child = {
          suffix: node.depth === 0 ? label : label + '.' + node.suffix,
          depth: node.depth + 1,
          tld: node.depth === 0 ? label : node.tld,
          leaf: null,
          children: Object.create(null),
        };
        node.children[label] = child;
      }
      node = child;
    }
    node.leaf = { domain: domain, dns: dns, dnsKey: dnsKey };
  }
  function mergeSummaries(summaries) {
    var count = 0;
    var key = null;
    var dns;
    var mixed = false;
    for (var i = 0; i < summaries.length; i++) {
      var summary = summaries[i];
      if (summary.count === 0) continue;
      if (count === 0) {
        count = summary.count;
        key = summary.key;
        dns = summary.dns;
        mixed = summary.mixed;
      } else {
        mixed = mixed || summary.mixed || key !== summary.key;
        count += summary.count;
      }
    }
    return { count: count, key: key, dns: dns, mixed: mixed };
  }
  function summarize(node) {
    var childKeys = Object.keys(node.children);
    var childSummaries = [];
    for (var i = 0; i < childKeys.length; i++) childSummaries.push(summarize(node.children[childKeys[i]]));
    node.childrenSummary = mergeSummaries(childSummaries);
    var ownSummary = node.leaf
      ? { count: 1, key: node.leaf.dnsKey, dns: node.leaf.dns, mixed: false }
      : { count: 0, key: null, dns: undefined, mixed: false };
    node.summary = mergeSummaries([ownSummary, node.childrenSummary]);
    return node.summary;
  }
  function emit(node) {
    if (node.leaf) result[node.leaf.domain] = node.leaf.dns;
    var cs = node.childrenSummary;
    var suffixKey = '.' + node.suffix;
    var canMerge =
      cs.count >= 2 &&
      !cs.mixed &&
      (node.depth >= 3 || (node.depth === 2 && node.tld.length !== 2)) &&
      !patternKeys[suffixKey];
    if (canMerge) {
      result[suffixKey] = cs.dns;
      return;
    }
    var childKeys = Object.keys(node.children);
    for (var i = 0; i < childKeys.length; i++) emit(node.children[childKeys[i]]);
  }
  summarize(root);
  var rootKeys = Object.keys(root.children);
  for (var r = 0; r < rootKeys.length; r++) emit(root.children[rootKeys[r]]);
  return result;
}

function applyNodeDomainDns(config, originalDns, originalHosts, originalProxies) {
  if (!Array.isArray(originalProxies) || originalProxies.length === 0) return;
  if (!originalDns || typeof originalDns !== 'object') originalDns = {};

  var listen = parseListenValue(originalDns['listen']);
  var proxyServerNameservers = toNonEmptyList(originalDns['proxy-server-nameserver']);
  var policyEntries = objectEntries(
    Object.assign({}, originalDns['nameserver-policy'], originalDns['proxy-server-nameserver-policy']),
  );

  var originalProxyDomains = collectProxyDomains(originalProxies);
  var isOriginalProxyDomain = createDomainMatcher(originalProxyDomains);

  var shouldRewriteByProxyNameserver = isSingleLocalListenDns(proxyServerNameservers, listen);
  var shouldRewriteByPolicy = false;
  for (var i = 0; i < policyEntries.length; i++) {
    if (isOriginalProxyDomain(policyEntries[i][0]) && isSingleLocalListenDns(policyEntries[i][1], listen)) {
      shouldRewriteByPolicy = true;
      break;
    }
  }
  var shouldRewriteByHosts =
    proxyServerNameservers.length === 0 || shouldRewriteByProxyNameserver || shouldRewriteByPolicy;

  var mappedProxies = shouldRewriteByHosts ? applyHostsToProxies(originalProxies, originalHosts) : originalProxies;
  config.proxies = mappedProxies;

  var proxyDomains = collectProxyDomains(mappedProxies);
  var matchProxyDomain = createDomainMatcher(proxyDomains);

  var privateDns = [];
  var seenDns = Object.create(null);
  var combinedDns = normalizeDnsList(originalDns['nameserver']).concat(normalizeDnsList(proxyServerNameservers));
  for (var d = 0; d < combinedDns.length; d++) {
    var dnsItem = combinedDns[d];
    if (seenDns[dnsItem]) continue;
    if (shouldFilterDns(dnsItem, listen)) continue;
    seenDns[dnsItem] = true;
    privateDns.push(dnsItem);
  }

  var nodeDomainPolicies = {};
  for (var p = 0; p < policyEntries.length; p++) {
    var domain = policyEntries[p][0];
    var dns = policyEntries[p][1];
    if (!matchProxyDomain(domain) || dns == null) continue;
    var dnsList = normalizeDnsList(dns);
    if (dnsList.length === 0) continue;
    var hasLocalListen = false;
    for (var l = 0; l < dnsList.length; l++) {
      if (isLocalListenTarget(parseDnsAddress(dnsList[l]), listen)) {
        hasLocalListen = true;
        break;
      }
    }
    if (hasLocalListen) continue;
    nodeDomainPolicies[domain] = Array.isArray(dns) ? dnsList : dnsList[0];
  }

  if (privateDns.length > 0) {
    var coveredPatterns = Object.keys(nodeDomainPolicies);
    for (var c = 0; c < proxyDomains.length; c++) {
      var proxyDomain = proxyDomains[c];
      var covered = false;
      for (var cp = 0; cp < coveredPatterns.length; cp++) {
        if (matchDomainPattern(coveredPatterns[cp], proxyDomain)) {
          covered = true;
          break;
        }
      }
      if (!covered) nodeDomainPolicies[proxyDomain] = privateDns;
    }
  }

  var matchedPolicyDomains = Object.keys(nodeDomainPolicies);
  var isAllProxyDomainsCovered = proxyDomains.length === matchedPolicyDomains.length;
  if (isAllProxyDomainsCovered) {
    for (var md = 0; md < matchedPolicyDomains.length; md++) {
      if (proxyDomains.indexOf(matchedPolicyDomains[md].toLowerCase()) === -1) {
        isAllProxyDomainsCovered = false;
        break;
      }
    }
  }
  var proxyServerPolicy = isAllProxyDomainsCovered
    ? simplifyDomainPolicy(nodeDomainPolicies)
    : nodeDomainPolicies;
  if (Object.keys(proxyServerPolicy).length > 0) {
    config.dns['proxy-server-nameserver-policy'] = proxyServerPolicy;
  }

  var originalFakeIpFilter = toNonEmptyList(originalDns['fake-ip-filter']);
  var currentFakeIpFilter = Array.isArray(config.dns['fake-ip-filter']) ? config.dns['fake-ip-filter'] : [];
  for (var f = 0; f < originalFakeIpFilter.length; f++) {
    var filterPattern = originalFakeIpFilter[f];
    if (matchProxyDomain(filterPattern) && currentFakeIpFilter.indexOf(filterPattern) === -1) {
      currentFakeIpFilter.push(filterPattern);
    }
  }
  config.dns['fake-ip-filter'] = currentFakeIpFilter;
}
