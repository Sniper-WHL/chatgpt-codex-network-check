from pathlib import Path
from PIL import Image, ImageDraw
import hashlib
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import zipfile

root = Path(__file__).resolve().parent
workspace = root.parent
outputs = workspace / 'dist'
outputs.mkdir(exist_ok=True)
compiler = shutil.which('go')
if not compiler:
    raise SystemExit('Go 1.26 or later is required; install Go and add it to PATH.')
version = subprocess.check_output([compiler, 'version'], text=True).strip()

environment = dict(os.environ, GOOS='darwin', CGO_ENABLED='0', GOENV='off', GOTOOLCHAIN='local', GOPROXY='off', GOFLAGS='')
slices = []
for arch in ['amd64', 'arm64']:
    destination = outputs / ('NetworkCheck-' + arch)
    print('Building native macOS ' + arch + ' executable...', flush=True)
    subprocess.run([str(compiler), 'build', '-trimpath', '-ldflags', '-s -w', '-o', str(destination), '.'], cwd=root, env=dict(environment, GOARCH=arch), check=True)
    binary = destination.read_bytes()
    header = struct.unpack_from('<8I', binary)
    assert header[0] == 0xFEEDFACF and header[3] == 2, 'Output is not a 64-bit Mach-O executable'
    expected = 0x01000007 if arch == 'amd64' else 0x0100000C
    assert header[1] == expected
    offset = 32
    load_commands = []
    for _ in range(header[4]):
        command, size = struct.unpack_from('<II', binary, offset)
        assert size >= 8 and offset + size <= len(binary)
        if command == 0x32:
            platform, minimum, sdk, tools = struct.unpack_from('<4I', binary, offset + 8)
            load_commands.append({'platform': platform, 'minimum': '%d.%d.%d' % (minimum >> 16, (minimum >> 8) & 255, minimum & 255)})
        if command == 0x1D:
            dataoffset, datasize = struct.unpack_from('<II', binary, offset + 8)
            assert dataoffset + datasize <= len(binary)
            assert binary[dataoffset:dataoffset+4] == b'\xfa\xde\x0c\xc0', 'Invalid Mach-O signature structure'
        offset += size
    slices.append({'arch':arch,'cpu':header[1],'subtype':header[2],'binary':binary,'loadCommands':load_commands})

app_name = 'ChatGPT_Codex_网络检测.app'
app = outputs / app_name
macos = app / 'Contents' / 'MacOS'
resources = app / 'Contents' / 'Resources'
macos.mkdir(parents=True, exist_ok=True)
resources.mkdir(parents=True, exist_ok=True)

alignment = 16384
next_offset = alignment
fat_arch = []
for part in slices:
    fat_arch.append((part['cpu'], part['subtype'], next_offset, len(part['binary']), 14))
    next_offset = (next_offset + len(part['binary']) + alignment - 1) // alignment * alignment
fat = bytearray(next_offset)
struct.pack_into('>II', fat, 0, 0xCAFEBABE, len(slices))
for i, (part, entry) in enumerate(zip(slices, fat_arch)):
    struct.pack_into('>5I', fat, 8 + 20 * i, *entry)
    start = entry[2]
    fat[start:start+entry[3]] = part['binary']
universal = macos / 'NetworkCheck'
universal.write_bytes(fat)
universal.chmod(0o755)

info = {
    'CFBundleName': 'ChatGPT 与 Codex 网络检测',
    'CFBundleDisplayName': 'ChatGPT 与 Codex 网络检测',
    'CFBundleIdentifier': 'com.local.chatgptcodex.networkcheck',
    'CFBundleExecutable': 'NetworkCheck',
    'CFBundlePackageType': 'APPL',
    'CFBundleSignature': 'NChk',
    'CFBundleShortVersionString': '1.0.0',
    'CFBundleVersion': '1',
    'CFBundleIconFile': 'NetworkCheck.icns',
    'CFBundleDevelopmentRegion': 'zh_CN',
    'LSMinimumSystemVersion': '13.0',
    'NSHighResolutionCapable': True,
    'NSSupportsAutomaticGraphicsSwitching': True,
    'NSDesktopFolderUsageDescription': '用于将用户选择导出的网络检测报告保存到桌面。',
    'NSAppTransportSecurity': {'NSAllowsLocalNetworking': True},
}
(app / 'Contents' / 'Info.plist').write_bytes(plistlib.dumps(info, sort_keys=False))
(app / 'Contents' / 'PkgInfo').write_bytes(b'APPLNChk')
shutil.copyfile(root / 'window.js', resources / 'window.js')

icon = Image.new('RGBA', (1024, 1024), (0,0,0,0))
draw = ImageDraw.Draw(icon)
draw.rounded_rectangle((54,54,970,970), radius=205, fill=(21,42,73))
points = [(284,666),(512,300),(748,666)]
draw.line([points[0],points[1],points[2],points[0]], fill=(100,192,244), width=38, joint='curve')
for x,y in points:
    draw.ellipse((x-70,y-70,x+70,y+70),fill=(255,255,255))
icon.save(resources / 'NetworkCheck.icns', format='ICNS')

readme = '''ChatGPT 与 Codex 网络检测 · macOS 版

适用范围：macOS 13 Ventura 或更新版本；同时包含 Intel 与 Apple Silicon 的原生启动程序。
无需安装 Python、Node.js 或 Go。应用界面使用 macOS 系统自带组件。

使用步骤
1. 将 ChatGPT_Codex_macOS.zip 传到 Mac，在 Mac 上用“归档实用工具”解压。
2. 把“ChatGPT_Codex_网络检测.app”拖到 Mac 桌面或“应用程序”文件夹。
3. 双击打开，程序会自动检测。更换网络 / 代理后，点击“重新检测”。
4. “复制报告”可复制完整结果；“保存到桌面”会导出文本报告。

检测内容
ChatGPT 网页、OpenAI 登录、Codex 网页与标准后端、OpenAI API 的认证入口，并可附加探测流式入口。
支持系统的 HTTPS / SOCKS 代理、启动环境中的代理变量、Codex .env 配置以及手动 HTTP / SOCKS 代理。
绿色表示入口正常或明确要求认证；橙色表示访问受限 / 需验证；红色表示连接失败。
不会发起模型生成请求，不提取或发送账号密码、API Key、Cookie 或 Codex 登录令牌。

Mac 代理注意事项
Finder 启动的应用通常不继承终端的 shell 配置。若自动检测未找到终端代理，可选手动代理或使用 ~/.codex/.env 的代理配置。
本版不执行 PAC / 自动发现代理规则。发现此类规则会显示“系统自动代理待确认”，请手动填入实际的 HTTP / SOCKS 代理地址。
“直接连接”仍可能经过系统 VPN / TUN。程序不会修改网络设置。
“入口可达，需登录”只能确认认证入口网络可达，账号、额度、真实消息 / 任务和持续流式连接仍需登录后验证。

交付验证范围
已验证检测逻辑、Mac 代理配置解析、结果界面和两个原生可执行文件的包结构。
当前开发电脑是 Windows，未能在真实 Mac 上启动验证；这是未签名、未经过 Apple 公证的测试版。
若 macOS 提示无法验证开发者，请只对本应用使用“系统设置 → 隐私与安全性 → 仍要打开”，并再次确认“打开”。无需关闭系统安全保护。
Apple 官方说明：https://support.apple.com/zh-cn/102445

启动问题排查
如窗口无法打开，启动记录位于 ~/Library/Logs/ChatGPTCodexNetworkCheck/startup.log。
也可双击同目录的“生成Mac检测报告.command”，直接导出网络检测报告。
如果文件传输丢失了执行权限，可在 Mac 终端输入 chmod +x，拖入 .app/Contents/MacOS/NetworkCheck，再回车；建议始终在 Mac 上解压原始 ZIP，以保留权限。
如果系统版本早于 macOS 13，需要单独制作兼容旧系统的版本。
'''
(outputs / 'ChatGPT_Codex_macOS_使用说明.txt').write_text(readme, encoding='utf-8')
command = '#!/bin/sh\nTASK_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nAPP="$TASK_DIR/' + app_name + '"\nOUT="$HOME/Desktop/ChatGPT_Codex_Mac_网络检测_$(date +%Y%m%d_%H%M%S).txt"\n"$APP/Contents/MacOS/NetworkCheck" --diagnose "$OUT"\nRESULT=$?\nif [ "$RESULT" -eq 0 ]; then printf "报告已保存：%s\\n" "$OUT"; else printf "检测未完成，请将错误信息发回。\\n"; fi\nprintf "按回车关闭此窗口。"\nread -r REPLY\nexit "$RESULT"\n'

zip_path = outputs / 'ChatGPT_Codex_macOS.zip'
with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as package:
    paths = [app, *sorted(app.rglob('*'))]
    for path in paths:
        name = path.relative_to(outputs).as_posix() + ('/' if path.is_dir() else '')
        entry = zipfile.ZipInfo(name)
        entry.create_system = 3
        executable = path == universal
        mode = (stat.S_IFDIR | 0o755) if path.is_dir() else (stat.S_IFREG | (0o755 if executable else 0o644))
        entry.external_attr = (mode << 16) | (0x10 if path.is_dir() else 0)
        entry.compress_type = zipfile.ZIP_DEFLATED
        package.writestr(entry, b'' if path.is_dir() else path.read_bytes())
    for name, data, mode in [('先读我_macOS.txt', readme.encode('utf-8'), 0o644), ('生成Mac检测报告.command', command.encode('utf-8'), 0o755)]:
        entry = zipfile.ZipInfo(name); entry.create_system = 3; entry.external_attr = (stat.S_IFREG | mode) << 16; entry.compress_type = zipfile.ZIP_DEFLATED
        package.writestr(entry, data)

with zipfile.ZipFile(zip_path) as package:
    assert package.testzip() is None
    parsed = plistlib.loads(package.read(app_name + '/Contents/Info.plist'))
    assert parsed['CFBundleExecutable'] == 'NetworkCheck'
    permissions = (package.getinfo(app_name+'/Contents/MacOS/NetworkCheck').external_attr >> 16) & 0o777
    assert permissions == 0o755
    packaged = package.read(app_name+'/Contents/MacOS/NetworkCheck')
    magic, count = struct.unpack_from('>II', packaged)
    assert magic == 0xCAFEBABE and count == 2
    for i,part in enumerate(slices):
        cpu,subtype,offset,size,align = struct.unpack_from('>5I', packaged, 8+20*i)
        assert packaged[offset:offset+size] == part['binary']
        assert offset % (1 << align) == 0

evidence = {'compiler':version,'minimumMacOS':'13.0','architectures':[{'name':p['arch'],'cpu':hex(p['cpu']),'size':len(p['binary']),'loadCommands':p['loadCommands']} for p in slices],'macGuiRunVerified':False,'signedByAppleDeveloper':False,'archive':str(zip_path),'zipBytes':zip_path.stat().st_size,'sha256':hashlib.sha256(zip_path.read_bytes()).hexdigest(),'executableZipMode':'0755','bundlePlistVerified':True,'fatSlicesVerified':True}
(outputs/'package-verification.json').write_text(json.dumps(evidence,indent=2,ensure_ascii=False),encoding='utf-8')
print(json.dumps(evidence,ensure_ascii=False),flush=True)
