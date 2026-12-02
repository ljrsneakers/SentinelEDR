# M4.382a 独立 Linux 破坏性夹具

该镜像只验证三项真实副作用：隔离并安全恢复测试临时目录中的一个专用文件，以及向镜像内创建、移入独立
cgroup v2 的单个测试子进程发送一次 `SIGTERM`。它不会连接 Center、Agent、数据库、Redis或网络，
不会操作业务目录、宿主服务或宿主进程；生产端的双开关也不会因此打开。

从仓库根执行：

```powershell
docker build -f deploy/host-response-fixture/Dockerfile -t sentineledr-m4382a-host-response-fixture .
docker run --rm --init --privileged --cgroupns=private --network=none --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m `
  -e SENTINELEDR_HOST_RESPONSE_DESTRUCTIVE_FIXTURE=M4.382a-temporary-quarantine-restore-and-child-only `
  sentineledr-m4382a-host-response-fixture
```

缺少逐字相等的环境确认词时测试只会 `SKIP`。`--init` 确保执行器不会以受保护的 PID 1 运行；
`--privileged` 仅用于在一次性私有 cgroup namespace
中创建专用子 cgroup；运行容器禁网、根文件系统只读，并在退出时删除。测试先证明错误 cgroup 不会
发送信号，再以精确 cgroup 正向执行，并验证持久终态重放不会再次发送信号。
文件侧会验证隔离对象仍为密文、恢复目标为精确`0600`普通文件、内容一致、密文对象在恢复后仍保留，
并验证跨重开恢复终态不会再次写入目标。
