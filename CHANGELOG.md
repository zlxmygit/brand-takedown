# 更新日志

## v1.5.0

- 针对**独立换牌全站 1:1 复刻（Brand-Swapped Storefront Clone）**场景升级完整证据链与投诉拆轨能力：
  - `profile.schema.json` 与 `brand_registry.py` 新增可选 `trade_dress`（支持 `registered` / `pending` / `unregistered` 状态与证书校验）与 `product_catalog_signatures`（型号代码、独有文案特征、官方客服电话、自定义主题前缀）。
  - `case_manager.py` 的 `INFRINGING_TYPES` 新增 `TRADE_DRESS_CLONE`；`packets.py` 新增 `TRADE_DRESS` 主张支持（适配 `TRADEMARK_NOTICE` / `DSA_NOTICE` / `REGULATORY_FILING`，严禁混入 US DMCA `COPYRIGHT_NOTICE`，并对未注册商业外观显式附加高门槛提醒）。
  - 增强 `recon_target.py` 的 `extract_storefront_fingerprints`（提取页面标题、Shopify Shop ID、自定义 section ID、静态资源文件名、商品 slug、可见邮箱与电话），并新增 `capture-baseline` 官网基线只读采集与 `compare-sites` 离线双站复刻比对子命令（输出结构重合、高重合文案、找替换漏网残迹及商品命名映射对，均标记 `CLONE_COMPARISON_HINT_NOT_PROOF_OF_INFRINGEMENT`）。
  - 新增 [独立换牌全站复刻处置手册](references/storefront-clone-playbook.md)，同步更新法域规则、通道指南、模板与离线回归测试套件。
  - 修复 `recon_target.py` `query_rdap` 单候选域 TLS/传输异常处理，确保子域名（如 `www.`）遇 TLS 记录层故障时平滑回退至可注册主域。
  - 优化 `extract_storefront_fingerprints`：`ga_ids` 大小写精确匹配（避免误抓 `g-recaptcha`）、`page_title` 执行 HTML 实体反转义、`custom_section_ids` 过滤纯十六进制 App Block ID，并兼容 `/sitemap_products_*.xml` 商品目录提取。
  - `compare_storefront_snapshots` 新增品牌词掩码去噪比对（`brand_swapped_copy_snippets`），自动识别「仅替换品牌名」的换牌重合句，并在 [独立换牌全站复刻处置手册](references/storefront-clone-playbook.md) 补充独立站 `429` 限流下的合规只读 Sitemap 与 `add-evidence` 导入策略（严禁伪装 UA 绕过）。

## v1.4.3

- 支持 macOS、Windows 和 Linux，Windows 可直接使用 PowerShell。
- 适配文件锁、目录权限、原子写入和中文路径。
- 补齐 Windows 时区数据安装与三系统使用说明。
- 增加跨平台测试，源码和安装包通过六组环境验证后发布。


## v1.4.2

- 修复大页面取证状态，补件可独立登记回执且不增加升级轮次。
- 暂停反通知涉及通道的常规催办，增加下线复核与恢复告警。
- 增加雷达归档、去重和中断恢复，支持重新审核已归档域名。
- 更新公共后缀规则，补齐更新、回退和连续流程测试。

## v1.4.1

- 修复巡检中断、网页解析耗时和代理邮箱导出问题。
- 修正域名雷达、DNS/RDAP 校验、图片透明度与调色板处理。
- 将 HMAC 策略贯穿材料审批和导出，修正权利类型及属地匹配。
- 补充回归测试，安装包解压测试通过后再发布。

## v1.4.0

- 在 `recon_target.py` 新增零依赖 64-bit 差异感知哈希 (`dHash`) 图片比对能力与 `compare-images` 子命令：支持纯标准库解码 8-bit PNG（过滤类型 `0..4`、色彩类型 `0/2/3/4/6`）与未压缩 `8/24/32`-bit BMP（macOS 可回退至 `/usr/bin/sips`），输出汉明距离与 `VISUAL_SIMILARITY_HINT_NOT_PROOF_OF_INFRINGEMENT` 辅助复核线索。
- 新增可选本地 `BRAND_TAKEDOWN_HMAC_KEY` 环境变量驱动的 `HMAC-SHA256` 证据清单签名与校验机制，以及 `refresh-manifest --require-hmac` 强制验签开关（明确区分本地完整性校验与外部可信时间戳 TSA）。

## v1.3.0

- 升级 `ct_radar.py`：新增零依赖离线拼写抢注与仿冒变体生成器（漏字母、邻位换位、字符重复、连字符增删、ASCII 同形视觉替换与商业组合词前缀/后缀），严格排除品牌白名单与内部保留域。
- 新增基于安全 HTTPS DoH 的受控域名 `A`/`MX` 存活快筛 (`--include-lookalikes` / `--lookalike-limit`)，捕捉尚未申请 SSL 证书或仅配置仿冒发信 `MX` 记录的活跃钓鱼域，沿用 `PENDING_REVIEW` -> 人工 `triage` 状态机。

## v1.2.0

- 新增 **Lumen Database** 公共档案防隐私暴露与授权代理署名护栏：`profile.schema.json` 与 `brand_registry.py` 新增可选 `public_filing_agent` 代理署名人/商用邮政地址配置及格式校验。
- `packets.py` 支持 `public_archive_expected` 与 `use_public_filing_agent` 安全切换机制：对预期公开归档渠道自动改用代理署名（未配置代理时 fail-closed 拦截，除非经隐私复核显式允许主署名人）。
- 在 `SKILL.md`、`channel-playbook.md`、`legal-jurisdictions.md`、`policy-sources.json` (`S12`) 及投诉文书模板补全公开披露隐私自检护栏。

## v1.1.0

- 增强域名 RDAP 查询：支持子域名逐级回退至可注册主域（兼容常见二级公共后缀），并结构化提取注册商、IANA ID、注册/到期时间、abuse 邮箱/电话、NS 与归一化 `status_codes`。
- 新增受控公网 IP RDAP（IANA IPv4/IPv6 bootstrap 最长前缀匹配）与 Google DoH Team Cymru TXT ASN 归属补全，写入不可信线索 `ip_intel` 字段（`HOSTING_HINT_NOT_PROOF_OF_ATTRIBUTION`），零外部 `dig`/`whois` 依赖。
- 增强 `check_liveness.py`：归一化 `client hold` / `clientHold` 等注册状态并支持 `--check-rdap` 按主机去重查询注册冻结信号，同时保持人工复核边界。

## v1.0.1

- 修复案件隔离、域名冲突和并发写入问题。
- 加强网络访问校验与证据快照完整性验证。
- 完善投诉审批、反通知提醒和案件跟进流程。
- 优化域名发现与查询，补充 150 项回归测试。
