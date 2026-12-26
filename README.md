# HideMuMu

Windows MuMu Player 12 的本地去广告补丁。

- 清理范围：启动图广告、ProgramAds 弹窗及配置/拉取/缓存、广告统计上报、服务消息与通知中心、去广告 campaign、会员购买/试用入口、会员过期弹窗。

## 编译

```bat
csc -nologo -target:exe -win32manifest:app.manifest -out:HideMuMu.exe HideMuMu.cs
```

## 用法

```bat
HideMuMu.exe                 自动检测并修补
HideMuMu.exe --restore       恢复原始 exe
HideMuMu.exe --dir <路径>    指定 MuMu 目录
```

## 备份与恢复

修补前会在原 exe 同目录生成 `.bak` 备份：

```text
nx_main\MuMuNxMain.exe.bak
nx_main\MuMuNxService.exe.bak
nx_main\MuMuNxLauncher.exe.bak
nx_device\15.0\shell\MuMuNxDevice.exe.bak
```

## 说明

- 需要管理员权限。
- 版本未知或文件缺失时不会修改文件。
- MuMu 更新后重新运行程序即可。
