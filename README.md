# 纠删碎片验算与重建台

离线核对小型条带的碎片来源、缺片与摘要。输入是按槽位区分的系统式数据块和单个 XOR 校验块。对于 2 到 8 个数据槽，单校验块允许恢复一个确定的缺槽。每个槽对应不同存储节点，重复接报或相同内容不会增加槽位数。

## 快速运行

需要 Python 3.11+ 和标准库。首次演示请使用一个新的 SQLite 文件。

```sh
python -B -m chunkrepair --db demo.sqlite demo
python -B -m chunkrepair --db demo.sqlite snapshot published_diagnostics
python -B -m chunkrepair --db demo.sqlite snapshot published_artifacts
python -B -m chunkrepair --db demo.sqlite audit
python -B -m unittest discover -s tests -t . -v
```

演示从四槽条带开始，一个损坏槽和一个缺失槽阻塞重建。诊断授权仍可发出带来源的盘点。健康节点重新接报后，新的盘点有三个可信槽，重建剩余数据槽并发布工件。两个发布在不同表中保存。旧盘点及其失败决定仍可检查。

## 独立操作

| 入口 | 提交与结果 |
| --- | --- |
| `manifest.register` | 提交 `stripe`、连续的 `generation`、数据槽数 `data_count`、原始字节数 `size`、`artifact_digest` 和槽位声明列表 `slots`。每个槽声明整数 `index`、`node` 和 `digest`。 |
| `fragment.observe` | 提交条带代次、`index`、授权放置的 `node`、连续 `sequence` 与 `bytes_hex`。用 JSON `null` 明确报告缺片。 |
| `inventory.capture` | 给条带代次和 `capture` 名称，把当前观察固化为不可变盘点。快照区分尚未接报、报告缺片、长度错误和摘要不匹配。 |
| `repair.attempt` | 提交 `capture`，以固化盘点为依据尝试恢复或完整验算。检查重建槽摘要、XOR 一致性、零填充和原工件 SHA-256。 |
| `publication.grant` / `publication.revoke` | 发行或撤回固定主体、用途和条带代次的 `grant_id`。 |
| `publication.publish` | 使用 `publication`、`grant_id`、`principal`、`purpose` 与 `capture`。诊断报告输出槽位、节点、接报序次和结果。工件报告输出经过验算的字节与证明摘要。 |

`init` 创建库，`apply commands.json` 接受单个 JSON 命令或命令数组，`apply -` 从标准输入读取。每个命令使用 `id`、`action`、`args` 三个属性。参见 `fixtures/demo.json` 的完整输入。完全同义的 JSON 键顺序重投返回原收据。换 `id` 后重新提出业务请求，领域命令会再次检查当前约束。`snapshot TABLE` 按确定性顺序读取业务投影，供本地可信操作员使用。

每条命令与结果在同一个 SQLite 事务提交。业务拒绝保留原始请求和拒绝收据，并回滚该请求内的业务更改。`audit` 从空库重跑原始命令，比较结果、输入连续性和每张投影。发现差异时输出 JSON 差异清单并返回 1。`audit` 与 `snapshot` 通过只读连接运行。

## 编码与授权范围

原始字节顺序切分为等宽数据槽，最后一段补零。最高索引是逐字节 XOR 产生的校验槽。工件上限 4096 字节。SHA-256 值使用小写十六进制。放置清单和授权由可信本地操作员提交，演示使用合成节点与数据。摘要检查依赖已接受的清单。本地原始命令链可发现遗漏和非协调改写。
