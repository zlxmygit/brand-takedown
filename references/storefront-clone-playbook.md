# 独立换牌全站复刻（Brand-Swapped Storefront Clone）处置手册

当对方使用**完全独立的品牌名与独立域名**，绕过品牌关键词域名雷达，却在页面版式、Shopify/建站模板、产品规格与命名体系、UI 装饰素材、文案与客服信息上对原品牌进行 1:1 复刻时，不能套用单纯域名抢注或单一商标字面投诉流程。

## 1. 复刻线索识别清单（仅作取证线索，非法律定性）

使用 `recon_target.py capture-baseline` 固定官网基线快照，再与目标站 `CAP-*` 证据快照执行 `recon_target.py compare-sites`，重点核验以下 5 类特征：

1. **找替换漏网残迹（Find-and-Replace Residuals）**：目标站在将原品牌词全局替换为新品牌词时，常遗漏商品 URL handle（如配件仍残留原型号代码）、页脚独有拼写错误、官网客服电话/工作时段或客服工具弹窗配置。
2. **自定义主题结构与 UI 资产同源**：共享相同的自定义 section 前缀、CSS/JS 类名体系、按钮笔刷图、角标遮罩或卡片底图文件名。
3. **逐字搬运原创文案与媒体评测标题**：产品描述、FAQ、About 叙事及合作媒体报道标题中仅替换了型号和品牌名称。
4. **产品线与命名体系 1:1 映射**：仅将系列前缀字母替换（例如将 `<Brand A> <Series-X>` 映射为 `<Brand B> <Series-Y>`），而功率、扭矩、续航、轮径、车重与套装命名结构完全对照。
5. **局部换标实拍 / 改图**：车体/产品轮廓、背景构图与零件细节一致，仅涂改或替换车身贴花与水印（可结合 `recon_target.py compare-images` 做 64-bit `dHash` 初筛并人工肉眼复核）。

## 2. 四轨分拆策略与平台防拒单要点

严禁把所有问题塞进同一个通知或模板。应当按证据属性拆分为独立轨道，在 `packets.py` 中分别绑定对应权属与证据：

| 轨道 | 路由与主张类型 | 适用证据 | 平台审理与拒单避坑要点 |
| --- | --- | --- | --- |
| **1. 版权快打（优先）** | `COPYRIGHT_NOTICE` (`COPYRIGHT`，现行适用 US DMCA) | 原创产品图文、UI 装饰 PNG/JPG、定制主题代码片段、逐字复制的长段文案/独有拼写错误、改标盗图 | **切勿**将商业外观、外观专利或纯型号相似塞进 DMCA；逐条给出官方 `official_source_url` 与侵权页精确 URL 对照；注意如涉及 `Lumen Database` 或商家转发，按需启用 `public_archive_expected` 与 `public_filing_agent` |
| **2. 商业外观与虚假关联** | `TRADEMARK_NOTICE` (`TRADE_DRESS` / `TRADEMARK`) | URL 残留原品牌型号、照搬原客服电话引发来源混淆、整体视觉装潢复刻 | 未注册商业外观（`status: "unregistered"`）在 Lanham Act § 43(a) 下通常须证明**非功能性**与**第二含义**；Shopify 等平台自助 IP 表单对无注册号商业外观的拒单率较高，可能需要律师函或法院救济支撑 |
| **3. 工业外观专利** | `DESIGN_NOTICE` (`DESIGN`) | 已核准有效的外观专利证书、官方视图与目标产品对比图 | 严格区分 `registered` 与 `pending`；禁止将未授权申请中专利当作已生效权利投诉；未获得授权专利的硬件相似度需交由执业律师评估 |
| **4. 广告与生态渠道** | `ABUSE_REPORT` / 官方表单（逐一核验） | Google Ads 广告主信息、建站 SaaS、支付/客服插件与公开实体信息 | 仅能针对具体页面或欺诈/假冒事实向对应服务商官方入口提交；共享主题前缀、像素 ID 或第三方插件只能作为调查线索，不能直接推定同一主体控制 |

## 3. 实操标准作业顺序

1. 在品牌档案 `profile.json` 中补齐 `copyright_originals`、`trade_dress`（标注 `registered` 或 `unregistered`）以及 `product_catalog_signatures`（型号代码、独有文案特征、官方客服电话、自定义 section 前缀）。
2. 运行 `recon_target.py capture-baseline` 留存官网首页及核心产品/政策页基线快照。
3. 使用 `case_manager.py create --types COPYRIGHT_CLONE TRADE_DRESS_CLONE` 建案，并用 `recon_target.py run` 抓取目标站首页、重点车型 PDP、含残留型号的配件 URL 与联系/政策页。
   - **Shopify / CDN 速率或 `web-bot-auth` 429 应对**：部分建站商会对 `/products/*` 与 `/collections/*` 的非浏览器请求返回 `429 local_rate_limited`。此时**切勿伪装 UA 绕过防护**：可先抓取目标站与官网的 `/sitemap.xml` 找到带签名区间参数的商品目录站点地图（如 `/sitemap_products_1.xml?from=...&to=...`），一并抓取后跑 `compare-sites` 提取全站 SKU 映射与找替换残留；重点 PDP 的完整页面与高清截图改用人工/只读浏览器保存后通过 `recon_target.py add-evidence` 导入。
4. 运行 `recon_target.py compare-sites` 生成结构化对比报告，人工复核 `shared_copy_snippets`、`brand_swapped_copy_snippets`、`residual_signals` 与 `catalog_naming_signals` 后，再拆分轨道起草待审 `packets.py prepare` 投诉包。
