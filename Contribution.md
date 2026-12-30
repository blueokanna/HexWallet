# HexWallet Contributions

[English](#contributing) · [简体中文](#参与贡献) · [Contributors / 贡献者](#contributors)

## Contributing

1. Keep each pull request focused. Describe the problem, the proposed change, and any impact on existing wallets or integrations.
2. For code changes, run `tests/host/build.ps1`, `tests/host/policy_check.ps1`, and the checks that cover the affected feature. Include the commands and results in the pull request. If you tested on hardware, record the board profile and firmware configuration. [Testing guide](wiki/Testing.md)
3. When adding chain support or changing signing behavior, cite the relevant protocol specification and include regression coverage. Update the affected English and Chinese documentation in the same pull request. [Chain admission policy](wiki/Admission-Policy.md)

Contribution terms are in Section 7 of the project license. Use the private reporting channel in the contributor guide for security issues. [License](LICENSE) · [Contributor guide](wiki/Contributing.md) · [Security reporting](wiki/Contributing.md#reporting-a-security-issue)

## 参与贡献

1. 每个拉取请求聚焦一项改动。请说明要解决的问题、修改内容，以及对现有钱包或集成的影响。
2. 修改代码后，请运行 `tests/host/build.ps1`、`tests/host/policy_check.ps1` 和覆盖相关功能的检查，并在拉取请求中记录命令与结果。如进行了实板测试，请说明板卡型号和固件配置。[测试指南](wiki/Testing-zh.md)
3. 新增链支持或修改签名行为时，请引用相关协议规范并补充回归测试，同时在同一个拉取请求中更新受影响的中英文文档。[链支持准入策略](wiki/Admission-Policy-zh.md)

贡献条款见项目许可证第 7 节。安全问题请通过贡献指南中的私密渠道报告。[许可证](LICENSE) · [贡献指南](wiki/Contributing-zh.md) · [安全问题报告](wiki/Contributing-zh.md#报告安全问题)

## Contributors

| Contributor / 贡献者 | Contribution / 贡献内容 |
| :---: | --- |
| <a href="https://github.com/Yonkoo11"><img src="https://avatars.githubusercontent.com/u/90421462?v=4&amp;s=128" width="56" height="56" alt="GitHub avatar for Yonkoo11"><br><strong>@Yonkoo11</strong></a> | Submitted the Zcash NU8 update for transparent v5 transaction signing.<br>提交了 Zcash NU8 透明 v5 交易签名更新。[PR #1](https://github.com/blueokanna/HexWallet/pull/1) |
