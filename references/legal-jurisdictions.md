# 法域与主张审核规则

本文件是流程检查表，不是律师意见。来源核验记录见 [policy-sources.json](policy-sources.json)。
提交前重新核对现行法、服务商角色、目标市场、权利有效性及代表授权。

## 版权、商标、外观与欺诈分别核验

COPYRIGHT：明确原作、权属和具体复制位置；美国 DMCA 17 U.S.C. § 512(c)(3) 通知需要完整联系信息、
原作/侵权材料识别、善意和准确性/授权声明、签名。不能将纯商标争议塞进版权通知。
当前生成器的 COPYRIGHT_NOTICE 仅支持经人工确认的美国 DMCA 路径。

TRADEMARK / COUNTERFEIT：核对属地、登记/未登记状态、商品服务范围、有效性及实际混淆/假冒证据。
未经授权转售不自动等同假货；考虑真实商品转售、权利用尽、描述性使用、合理使用和许可。
15 U.S.C. §§ 1114、1125(a) 等依据不得混用或由品牌关键词自动选择。
加拿大 Notice-and-Notice、Passing Off、欧盟商标、英国、澳大利亚及中国路径均须独立审核。

TRADE_DRESS：区分已注册（`registered`，须附证书）与未注册（`unregistered`）商业外观。未注册商业外观
（如 Lanham Act § 43(a)）须人工审核非功能性（non-functionality）、第二含义（secondary meaning）与来源混淆证据；
不得将商业外观混入 DMCA 版权通知（`COPYRIGHT_NOTICE`），且部分平台表单在无注册证或法院命令时可能不予下架。

DESIGN：核对有效权利、保护范围、对比图及地域，不能从商品外形相似直接得出侵权结论。
PHISHING：必须有具体冒充和凭证/资金诱骗事实，公开支付公钥、共享像素或平台源码只是线索。
PRODUCT_SAFETY：须指定适用产品法规、具体要求和已观察缺陷，不能因品类包含锂电池就预填危险断言。

## EU DSA：角色与地域都要满足

Regulation (EU) 2022/2065 Article 16 处理托管服务上的具体非法内容通知。
仅凭支付机构身份、英国地址、欧元标价或一个 IP 不足以完成适用性判断。
每案应记录服务角色、欧盟联系和具体非法内容依据。UK-only 不自动变成 EU DSA 案件。

区分 Article 16(5) 对通知提交者的决定告知与 Article 17 对受限制服务接受者的理由说明。
Article 53 的投诉资格、服务接受者所在地/设立地 DSC 路径及转送机制由审核人核对，
不能一律按服务商总部发送。及时处理和免责条件不是“通知即自动侵权责任”。

## NIS2 注册数据请求

Directive (EU) 2022/2555 Article 28 的数据访问须结合国家实施、适用实体、合法利益、
充分理由、必要性与数据保护审核。72 小时回复要求不能改写为必须无条件交出所有身份和账单资料。
当前软件不自动生成 NIS2 披露请求；应由专业审核人选择最小必要数据并走真实官方流程。

## 提交前门禁（含公开归档隐私复核）

`packets.py` 将每项主张绑定真实目标、sealed capture、具体文件、权利索引、属地和来源核验；对于可能公开索引（如 `Lumen Database`）的渠道，配合 `public_filing_agent` 与 `public_archive_expected` 隔离私人联系信息，不暴露住宅地址或私人手机号。
仍然必须由人判断证据真实性、权利范围、例外、隐私脱敏与法律适用，不能把结构校验当成律师结论。
官方政策与透明度参考入口：
- US Copyright Office: https://www.copyright.gov/512/
- DSA: https://eur-lex.europa.eu/eli/reg/2022/2065
- NIS2: https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng
- Lumen Database: https://lumendatabase.org/
