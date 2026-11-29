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
| `writeback.issue` | 对一份已验算、且确实重建了某槽的盘点开工单，给出 `capture` 与目标 `node`。未重建槽的完整盘点会被拒绝。 |
| `writeback.deliver` | 记录在途意图并把带编号的写请求写入交换目录（`ticket`、`exchange`、`nonce`）。重投沿用同一编号。 |
| `writeback.acknowledge` | 读取节点自己的回执并把结果落库。节点若只报告字节已相等而未发生编号写，结果记为未证明，不能当作本工作完成。 |
| `writeback.dispatch` | 在原写无法证明且代次已被替换时，把工作交给独立备用节点并保留“以前是否发生仍未知”。 |
| `writeback.reserve` | 借用备用节点；容量按节点持久占用，本班只能接一个工作。 |
| `writeback.replacement` | 用新代次的真实接报结掉有证据的原写为历史完成。 |
| `writeback.verify` / `writeback.verified` | 让节点重读自身介质并回报摘要与累计写次数。 |

## 物理回写与交接

重建决策只证明可以用现有碎片算出字节，不证明介质已改写。工作台与每个节点控制端各用独立 SQLite 文件（`store.py` / `node.py`），只通过临时目录里的完整文件收发，不共用事务。节点在回答前把介质与带编号的投递账本一并提交，同一编号重投时重放账本而不是再写一次。回执丢失后工作台保留在途意图；重投可接回节点已记录的结果。若节点只发现字节早已相等（对照组由正常维护写入），工作台把该工作记为未证明，并要求换个真正的写者。代次被替换后，原节点不再接受该工作：能证明的按历史完成结掉，不能证明的交给一个独立备用节点真写并复验。回传的节点证据摘要与账本按实检查。

`init` 创建库，`apply commands.json` 接受单个 JSON 命令或命令数组，`apply -` 从标准输入读取。每个命令使用 `id`、`action`、`args` 三个属性。参见 `fixtures/demo.json` 的完整输入。完全同义的 JSON 键顺序重投返回原收据。换 `id` 后重新提出业务请求，领域命令会再次检查当前约束。`snapshot TABLE` 按确定性顺序读取业务投影，供本地可信操作员使用。

每条命令与结果在同一个 SQLite 事务提交。业务拒绝保留原始请求和拒绝收据，并回滚该请求内的业务更改。`audit` 从空库重跑原始命令，比较结果、输入连续性和每张投影。发现差异时输出 JSON 差异清单并返回 1。`audit` 与 `snapshot` 通过只读连接运行。

## 编码与授权范围

原始字节顺序切分为等宽数据槽，最后一段补零。最高索引是逐字节 XOR 产生的校验槽。工件上限 4096 字节。SHA-256 值使用小写十六进制。放置清单和授权由可信本地操作员提交，演示使用合成节点与数据。摘要检查依赖已接受的清单。本地原始命令链可发现遗漏和非协调改写。
