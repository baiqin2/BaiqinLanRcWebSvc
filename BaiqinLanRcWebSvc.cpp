// ============================================================================
// BaiqinLanRcWebSvc.cpp
// ----------------------------------------------------------------------------
// 局域网设备发现客户端 (独立 exe, 独立解决方案)
//   - 自绘分层窗口外壳(极光冷彩渐变标题栏, 无 Win32 标准边框/标题栏);
//   - UDP 7290 广播探测同 WiFi 下运行 LANRemoteControlWebService.exe(Baiqin06 组件)
//     的设备, 收到 BAIQIN_RC_REPLY|主机名|端口 应答后列入设备列表;
//   - 双击行由默认浏览器访问 http://IP:端口/;
//   - 工具栏显示本机联网状态: 固定文字变量"本机联网状态：" + 动态变量
//     (无线=真实 WiFi 名 SSID / 有线="已连接" / 未联网="未联网");
//   - 全程无绝对路径, Release|x64 / MT 静态链接, 换电脑随目录部署。
//
// 编译口径: Release|x64 / MT / /utf-8, Windows 子系统, 无第三方库
// ============================================================================
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windowsx.h>
#include <iphlpapi.h>
#include <wlanapi.h>
#include <gdiplus.h>

#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <commdlg.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "advapi32.lib")

#if defined(_MSC_VER)
#pragma execution_character_set("utf-8")
#endif

using namespace Gdiplus;

// ---------------------------------------------------------------------------
// 协议常量 (与服务端 Baiqin06.dll 保持一致)
// ---------------------------------------------------------------------------
static const int    kDiscoveryPort = 7290;
static const char* kProbeMagic = "BAIQIN_RC_PROBE";
static const char* kReplyMagic = "BAIQIN_RC_REPLY";
static const DWORD  kScanTimeoutMs = 3000;

// 自定义窗口消息
static const UINT WM_USER_DEVICES = WM_USER + 101; // LPARAM: heap std::vector<DeviceInfo>*
static const UINT WM_USER_NET = WM_USER + 102; // LPARAM: heap std::wstring* (本机联网状态全文)
static const UINT WM_USER_SCANNING = WM_USER + 103; // wParam: 1=扫描中 0=空闲

// ---------------------------------------------------------------------------
// 设备条目
// ---------------------------------------------------------------------------
struct DeviceInfo {
    std::wstring host;
    std::wstring ip;
    int          port;
};

// ---------------------------------------------------------------------------
// 网卡自检条目 (设置窗口「网卡选择」清单)
// ---------------------------------------------------------------------------
struct AdapterEntry {
    std::wstring guid;      // 适配器 GUID 字符串 (GetAdaptersAddresses->AdapterName)
    std::wstring name;      // 友好名 FriendlyName
    std::wstring desc;      // 驱动描述 Description
    std::wstring ip;        // 首个有效 IPv4
    std::wstring gw;        // 默认网关(可能为空)
    std::wstring ssid;      // 无线 WiFi 名(无则空)
    ULONG        ifType = 0;
    bool         available = false; // 真实物理网卡+有效IPv4, 可手动选择
    bool         virtual_ = false;
    bool         connected = false;
};

// 网卡选择配置: mode 0=自动(自检选用) 1=手动(固定 guid), 落盘 ini [Adapter]
// 手动模式支持多选: Guid 字段以分号分隔多个网卡 GUID
static struct {
    int          mode = 0;
    std::wstring guid;
} g_adp;

// 拆分分号/逗号分隔的多网卡 GUID(兼容旧版单值)
static std::vector<std::wstring> ParseAdpGuids(const std::wstring& s) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (wchar_t c : s) {
        if (c == L';' || c == L',') {
            if (!cur.empty()) { out.push_back(cur); cur.clear(); }
        }
        else {
            cur += c;
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// g_adp.guid(可多值) 是否包含指定网卡 GUID
static bool AdpGuidContain(const std::wstring& g) {
    for (const auto& v : ParseAdpGuids(g_adp.guid))
        if (v == g) return true;
    return false;
}

// ============================================================================
// 一、本机联网状态检测
//    固定前缀 L"本机联网状态：" + 动态段直接拼接, 运行时不出现 "+"
// ============================================================================
typedef DWORD(WINAPI* PFN_WlanOpenHandle)(DWORD, PVOID, PDWORD, PHANDLE);
typedef DWORD(WINAPI* PFN_WlanEnumInterfaces)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
typedef DWORD(WINAPI* PFN_WlanQueryInterface)(HANDLE, const GUID*, DWORD, PVOID, PDWORD, PVOID*, PVOID*);
typedef VOID(WINAPI* PFN_WlanFreeMemory)(PVOID);
typedef DWORD(WINAPI* PFN_WlanCloseHandle)(HANDLE, PVOID);

// 最小化 WLAN 当前连接属性结构(仅取已连接 SSID), 避免依赖完整 wlan.h
typedef struct _MY_DOT11_SSID { ULONG uSSIDLength; BYTE ucSSID[32]; } MY_DOT11_SSID;
typedef struct _MY_WLAN_CONNECTION_ATTRIBUTES {
    DWORD           isState;
    DWORD           wlanConnectionMode;
    WCHAR           strProfileName[256];
    MY_DOT11_SSID   dot11Ssid;
} MY_WLAN_CONNECTION_ATTRIBUTES;

// 通过 WlanQueryInterface(当前连接) 动态读取已连接 WiFi 的 SSID; 失败返回空串
static std::wstring GetWlanSsid(void) {
    HMODULE h = LoadLibraryW(L"wlanapi.dll");
    if (h == NULL) return L"";

    PFN_WlanOpenHandle       pOpen = (PFN_WlanOpenHandle)GetProcAddress(h, "WlanOpenHandle");
    PFN_WlanEnumInterfaces   pEnum = (PFN_WlanEnumInterfaces)GetProcAddress(h, "WlanEnumInterfaces");
    PFN_WlanQueryInterface  pQuery = (PFN_WlanQueryInterface)GetProcAddress(h, "WlanQueryInterface");
    PFN_WlanFreeMemory      pFree = (PFN_WlanFreeMemory)GetProcAddress(h, "WlanFreeMemory");
    PFN_WlanCloseHandle    pClose = (PFN_WlanCloseHandle)GetProcAddress(h, "WlanCloseHandle");
    if (pOpen == NULL || pEnum == NULL || pQuery == NULL || pFree == NULL || pClose == NULL) {
        FreeLibrary(h);
        return L"";
    }

    std::wstring ssid;
    HANDLE hClient = NULL;
    DWORD ver = 0;
    if (pOpen(2, NULL, &ver, &hClient) != ERROR_SUCCESS) {
        FreeLibrary(h);
        return L"";
    }

    PWLAN_INTERFACE_INFO_LIST ifList = NULL;
    if (pEnum(hClient, NULL, &ifList) == ERROR_SUCCESS && ifList != NULL) {
        for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
            // 只取已连接的无线接口
            if (ifList->InterfaceInfo[i].isState != wlan_interface_state_connected) continue;
            PVOID data = NULL;
            DWORD dataSize = 0;
            // wlan_intf_opcode_current_connection = 3: 直接返回当前连接属性(含 SSID)
            if (pQuery(hClient, &ifList->InterfaceInfo[i].InterfaceGuid, 3,
                NULL, &dataSize, &data, NULL) == ERROR_SUCCESS && data != NULL) {
                const MY_WLAN_CONNECTION_ATTRIBUTES* attr = (const MY_WLAN_CONNECTION_ATTRIBUTES*)data;
                const MY_DOT11_SSID& dot = attr->dot11Ssid;
                if (dot.uSSIDLength > 0 && dot.uSSIDLength <= 32) {
                    // ucSSID 为 UTF-8 原始字节, 转宽字符(兼容中文/特殊符号 SSID)
                    char utf8[33] = { 0 };
                    memcpy(utf8, dot.ucSSID, dot.uSSIDLength);
                    WCHAR wbuf[64] = { 0 };
                    int n = MultiByteToWideChar(CP_UTF8, 0, utf8, (int)dot.uSSIDLength, wbuf, 63);
                    if (n > 0) ssid.assign(wbuf, n);
                }
                if (ssid.empty() && attr->strProfileName[0] != L'\0') ssid = attr->strProfileName;
                pFree(data);
            }
            if (!ssid.empty()) break;
        }
        pFree(ifList);
    }
    pClose(hClient, NULL);
    FreeLibrary(h);
    // 去掉尾部空白/不可见字符
    while (!ssid.empty() && (ssid.back() == L' ' || ssid.back() == L'\0' || ssid.back() == L'\t' || ssid.back() == L'\r')) ssid.pop_back();
    return ssid;
}

// 大小写不敏感包含(英文 OEM/英文版 Windows 描述大小写不一, 避免漏判虚拟网卡)
static wchar_t LowerAscii(wchar_t c) { return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c; }
static bool CiContains(const std::wstring& hay, const wchar_t* kw) {
    if (!kw || !*kw) return false;
    std::wstring h, k;
    h.reserve(hay.size()); k.reserve(wcslen(kw));
    for (wchar_t c : hay) h.push_back(LowerAscii(c));
    for (const wchar_t* p = kw; *p; ++p) k.push_back(LowerAscii(*p));
    return h.find(k) != std::wstring::npos;
}

// 通用虚拟/回环/隧道/远控/代理网卡名称判定, 联网状态、设置清单、扫描三处共用同一口径
static bool IsVirtualAdapterName(const std::wstring& text) {
    static const wchar_t* kVirtualKw[] = {
        L"vethernet", L"hyper-v", L"wsl", L"virtualbox", L"vmware", L"vmnet",
        L"teredo", L"6to4", L"loopback", L"蓝牙", L"bluetooth", L"docker",
        L"nat", L"vnnic", L"vpn", L"代理", L"虚拟", L"中转",
        L"wintun", L"tailscale", L"zerotier", L"hamachi", L"wan miniport",
        L"npcap", L"default switch", L"vswitch", L"pppoe", L"wireguard"
    };
    for (const wchar_t* q : kVirtualKw) if (CiContains(text, q)) return true;
    return false;
}

// 枚举网卡: 缓冲区不足时按返回长度循环扩容, 换电脑网卡多/描述长也不致失败误报未联网
static DWORD GetAdapterList(ULONG flags, std::vector<BYTE>& buf) {
    ULONG len = 16 * 1024;
    buf.assign(len, 0);
    DWORD ret = GetAdaptersAddresses(AF_INET, flags, NULL, (PIP_ADAPTER_ADDRESSES)buf.data(), &len);
    for (int tries = 0; ret == ERROR_BUFFER_OVERFLOW && tries < 8; ++tries) {
        buf.assign(len, 0);
        ret = GetAdaptersAddresses(AF_INET, flags, NULL, (PIP_ADAPTER_ADDRESSES)buf.data(), &len);
    }
    return ret;
}

// 判定是否为真实可用的物理网卡(有线以太网/无线WiFi), 排除回环/隧道/虚拟交换机/蓝牙等
// 必须: Up 状态 + 非虚拟类型 + 名称/描述不含虚拟关键字 + 拥有有效 IPv4(非127/非169.254)
static bool IsRealPhysicalAdapter(PIP_ADAPTER_ADDRESSES p) {
    if (p == NULL || p->OperStatus != IfOperStatusUp) return false;
    // 硬类型排除: 回环(24)、隧道(131) 无论如何不算物理上网口
    if (p->IfType == 24 /*IF_TYPE_SOFTWARE_LOOPBACK*/ || p->IfType == 131 /*IF_TYPE_TUNNEL*/) return false;
    std::wstring text = L" ";
    if (p->FriendlyName) text += p->FriendlyName;
    if (p->Description) text += L" " + std::wstring(p->Description);
    if (IsVirtualAdapterName(text)) return false;
    for (PIP_ADAPTER_UNICAST_ADDRESS ua = p->FirstUnicastAddress; ua != NULL; ua = ua->Next) {
        if (ua->Address.lpSockaddr == NULL || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
        sockaddr_in* sa = (sockaddr_in*)ua->Address.lpSockaddr;
        ULONG ip = ntohl(sa->sin_addr.S_un.S_addr);
        BYTE a = (BYTE)(ip >> 24);
        if (a == 127 || a == 169) continue;   // 回环 / APIPA 自动私有地址
        return true;
    }
    return false;
}

// 枚举本机 IPv4 活动网卡, 拼接本机联网状态文字
// 判定口径: 真实物理网卡(有线以太网/无线WiFi) + Up + 有效 IPv4(非127/非169.254) 即视为联网;
// 网关作为优选增强项而非硬门槛(部分局域网/未拿到网关列表仍属在线),
// 不再用 InternetGetConnectedState 一刀切(其对纯内网/代理场景会误报 FALSE)。
static std::wstring DetectNetStatus(void) {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_INCLUDE_GATEWAYS;   // 必须带此位, 否则 FirstGatewayAddress 为空
    std::vector<BYTE> buf;
    DWORD ret = GetAdapterList(flags, buf);
    if (ret != ERROR_SUCCESS) return L"本机联网状态：未联网";

    PIP_ADAPTER_ADDRESSES pAdapters = (PIP_ADAPTER_ADDRESSES)buf.data();
    bool wired = false;
    bool wireless = false;
    bool found = false;
    for (PIP_ADAPTER_ADDRESSES p = pAdapters; p != NULL; p = p->Next) {
        if (!IsRealPhysicalAdapter(p)) continue;

        found = true;   // 真实物理网卡(Up) + 有效 IPv4 即在线, 网关非硬门槛
        if (p->IfType == IF_TYPE_IEEE80211) wireless = true;
        else if (p->IfType == IF_TYPE_ETHERNET_CSMACD) wired = true;
    }
    if (!found) return L"本机联网状态：未联网";

    // 固定文字变量前缀 + 动态变量直接拼接; 有线显示"已连接", 无线优先显示真实 WiFi 名
    if (wireless) {
        std::wstring ssid = GetWlanSsid();
        if (!ssid.empty()) return L"本机联网状态：WiFi " + ssid;
        return L"本机联网状态：无线已连接";
    }
    if (wired) return L"本机联网状态：已连接";
    return L"本机联网状态：未联网";
}

// 自检本机网卡清单(供设置窗口「网卡选择」), 复用 IsRealPhysicalAdapter 过滤口径
static void CollectAdapters(std::vector<AdapterEntry>& out) {
    out.clear();
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_INCLUDE_GATEWAYS;
    std::vector<BYTE> buf;
    DWORD ret = GetAdapterList(flags, buf);
    if (ret != ERROR_SUCCESS) return;

    for (PIP_ADAPTER_ADDRESSES p = (PIP_ADAPTER_ADDRESSES)buf.data(); p != NULL; p = p->Next) {
        AdapterEntry e;
        e.ifType = p->IfType;
        e.connected = (p->OperStatus == IfOperStatusUp);
        if (p->AdapterName) {
            int n = MultiByteToWideChar(CP_ACP, 0, p->AdapterName, -1, NULL, 0);
            if (n > 0) { wchar_t g[64] = { 0 }; MultiByteToWideChar(CP_ACP, 0, p->AdapterName, -1, g, 64); e.guid = g; }
        }
        if (p->FriendlyName) e.name = p->FriendlyName;
        if (p->Description) e.desc = p->Description;

        // 虚拟网卡判定(与 IsRealPhysicalAdapter 共用同一大小写不敏感口径)
        std::wstring text = L" ";
        if (p->FriendlyName) text += p->FriendlyName;
        if (p->Description) text += L" " + std::wstring(p->Description);
        e.virtual_ = IsVirtualAdapterName(text);

        // 取首个有效 IPv4 与网关
        for (PIP_ADAPTER_UNICAST_ADDRESS ua = p->FirstUnicastAddress; ua != NULL; ua = ua->Next) {
            if (ua->Address.lpSockaddr == NULL || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            sockaddr_in* sa = (sockaddr_in*)ua->Address.lpSockaddr;
            ULONG ip = ntohl(sa->sin_addr.S_un.S_addr);
            BYTE a = (BYTE)(ip >> 24);
            if (a == 127 || a == 169) continue;
            char ipstr[16] = { 0 }; inet_ntop(AF_INET, &sa->sin_addr, ipstr, sizeof(ipstr));
            wchar_t wip[16] = { 0 }; MultiByteToWideChar(CP_ACP, 0, ipstr, -1, wip, 16);
            e.ip = wip;
            break;
        }
        for (PIP_ADAPTER_GATEWAY_ADDRESS gw = p->FirstGatewayAddress; gw != NULL; gw = gw->Next) {
            if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
                sockaddr_in* sa = (sockaddr_in*)gw->Address.lpSockaddr;
                char gstr[16] = { 0 }; inet_ntop(AF_INET, &sa->sin_addr, gstr, sizeof(gstr));
                wchar_t wgw[16] = { 0 }; MultiByteToWideChar(CP_ACP, 0, gstr, -1, wgw, 16);
                e.gw = wgw;
                break;
            }
        }
        if (p->IfType == IF_TYPE_IEEE80211) e.ssid = GetWlanSsid();

        e.available = (!e.virtual_ && e.connected && !e.ip.empty());
        out.push_back(e);
    }
}

// ---------------------------------------------------------------------------
// 网络变化监听线程: NotifyAddrChange / NotifyRouteChange 阻塞等待本机地址/路由变化,
// 变化后立即重新检测并投递 WM_USER_NET, 实现近实时(插线/拔线/切 WiFi 即时刷新);
// 2 秒定时器作为兜底轮询。
// ---------------------------------------------------------------------------
static volatile LONG g_netWatchStop = 0;

static DWORD WINAPI NetWatchThread(LPVOID lp) {
    HWND hWnd = (HWND)lp;
    while (InterlockedCompareExchange(&g_netWatchStop, 0, 0) == 0) {
        // 阻塞直到 IPv4/IPv6 地址表变化; NO_ERROR 表示发生变化
        if (NotifyAddrChange(NULL, NULL) != NO_ERROR) break;
        if (InterlockedCompareExchange(&g_netWatchStop, 0, 0) != 0) break;
        {
            std::wstring* s = new std::wstring(DetectNetStatus());
            PostMessageW(hWnd, WM_USER_NET, 0, (LPARAM)s);
        }
        // 路由/默认网关变化(插线后拿到网关)也立即刷新
        if (NotifyRouteChange(NULL, NULL) != NO_ERROR) break;
        if (InterlockedCompareExchange(&g_netWatchStop, 0, 0) != 0) break;
        {
            std::wstring* s = new std::wstring(DetectNetStatus());
            PostMessageW(hWnd, WM_USER_NET, 0, (LPARAM)s);
        }
    }
    return 0;
}

// ============================================================================
// 二、UDP 探测扫描(后台线程) + TCP 监听校验
// ============================================================================
static bool TcpCheckPort(const std::wstring& ip, int port, int timeoutMs) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;

    u_long mode = 1; // 非阻塞
    ioctlsocket(s, FIONBIO, &mode);

    sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    InetPtonW(AF_INET, ip.c_str(), &addr.sin_addr);

    int rc = connect(s, (sockaddr*)&addr, (int)sizeof(addr));
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
        closesocket(s);
        return false;
    }

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(s, &wfds);
    timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    rc = select(0, NULL, &wfds, NULL, &tv);
    bool ok = false;
    if (rc > 0) {
        int err = 0;
        int len = (int)sizeof(err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &len);
        ok = (err == 0);
    }
    closesocket(s);
    return ok;
}

// 扫描线程: 广播探测 → 收应答 → TCP 校验 → PostMessage 回主线程
static std::atomic<bool> g_online(false);  // 本机是否联网, 未联网不扫描

static void ScanDevicesAsync(HWND hWnd) {
    if (!g_online) return;   // 未联网直接跳过, 不发起扫描
    std::thread([hWnd]() {
        PostMessageW(hWnd, WM_USER_SCANNING, 1, 0);

        WSADATA wsa = { 0 };
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            PostMessageW(hWnd, WM_USER_SCANNING, 0, 0);
            return;
        }

        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) {
            WSACleanup();
            PostMessageW(hWnd, WM_USER_SCANNING, 0, 0);
            return;
        }
        BOOL yes = TRUE;
        setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char*)&yes, sizeof(yes));
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));

        // 绑定任意端口接收应答
        sockaddr_in bindAddr = { 0 };
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_port = 0;
        bindAddr.sin_addr.s_addr = htonl(INADDR_ANY);
        bind(s, (sockaddr*)&bindAddr, (int)sizeof(bindAddr));

        // ---- 1. 收集本机各 IPv4 网段(含 vEthernet/NAT 虚拟交换机网卡) ----
        struct Range { ULONG self; ULONG net; ULONG bcast; };
        std::vector<Range> ranges;
        std::vector<BYTE> buf;
        GetAdapterList(GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, buf);
        // 换电脑/网卡变动后, 保存的手动 guid 可能已不存在, 此时回退自动(物理网卡), 避免扫不到任何网段
        bool manualActive = false;
        if (g_adp.mode == 1 && !g_adp.guid.empty()) {
            for (PIP_ADAPTER_ADDRESSES q = (PIP_ADAPTER_ADDRESSES)buf.data(); q != NULL; q = q->Next) {
                if (q->AdapterName == NULL) continue;
                wchar_t qg[64] = { 0 };
                MultiByteToWideChar(CP_ACP, 0, q->AdapterName, -1, qg, 64);
                if (AdpGuidContain(qg)) { manualActive = true; break; }
            }
        }
        for (PIP_ADAPTER_ADDRESSES p = (PIP_ADAPTER_ADDRESSES)buf.data(); p != NULL; p = p->Next) {
            // 手动指定网卡时, 仅扫描已勾选(可多选)网卡网段; 自动模式沿用真实物理网卡过滤
            if (g_adp.mode == 1 && manualActive) {
                if (p->AdapterName == NULL) continue;
                wchar_t g[64] = { 0 };
                MultiByteToWideChar(CP_ACP, 0, p->AdapterName, -1, g, 64);
                if (!AdpGuidContain(g)) continue;
            }
            else if (!IsRealPhysicalAdapter(p)) {
                continue;   // 只扫描真实有线/无线网卡网段, 排除虚拟网卡
            }
            for (PIP_ADAPTER_UNICAST_ADDRESS a = p->FirstUnicastAddress; a != NULL; a = a->Next) {
                sockaddr_in* sa = (sockaddr_in*)a->Address.lpSockaddr;
                if (sa->sin_family != AF_INET) continue;
                ULONG ip = ntohl(sa->sin_addr.s_addr);
                if ((ip >> 24) == 127) continue;
                ULONG maskLen = a->OnLinkPrefixLength;
                ULONG mask = (maskLen >= 32) ? 0xFFFFFFFF : (0xFFFFFFFF << (32 - maskLen));
                Range r;
                r.self = ip;
                r.net = ip & mask;
                r.bcast = (maskLen >= 32) ? r.net : (r.net | ~mask);
                ranges.push_back(r);
            }
        }

        // ---- 2. 探测发送: 全局广播 + 网段广播 + 网段内逐机单播(穿透 NAT/AP 隔离) ----
        auto sendProbeTo = [&](ULONG ipHost) {
            sockaddr_in target = { 0 };
            target.sin_family = AF_INET;
            target.sin_port = htons((u_short)kDiscoveryPort);
            target.sin_addr.s_addr = htonl(ipHost);
            sendto(s, kProbeMagic, (int)strlen(kProbeMagic), 0, (sockaddr*)&target, (int)sizeof(target));
            };
        {
            sockaddr_in bc = { 0 };
            bc.sin_family = AF_INET;
            bc.sin_port = htons((u_short)kDiscoveryPort);
            inet_pton(AF_INET, "255.255.255.255", &bc.sin_addr);
            sendto(s, kProbeMagic, (int)strlen(kProbeMagic), 0, (sockaddr*)&bc, (int)sizeof(bc));
        }
        for (const auto& r : ranges) {
            sendProbeTo(r.bcast);
            ULONG span = r.bcast - r.net;
            ULONG end = (span > 4096) ? (r.net + 4096) : r.bcast;
            for (ULONG ip = r.net + 1; ip < end; ++ip) {
                if (ip == r.self) continue;
                sendProbeTo(ip);
            }
        }

        // ---- 3. 接收 UDP 应答并 TCP 校验 ----
        auto* outList = new std::vector<DeviceInfo>();
        std::vector<std::wstring> foundIps;
        auto deadline = GetTickCount64() + kScanTimeoutMs;
        char rxBuf[512] = { 0 };

        while (GetTickCount64() < deadline) {
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(s, &fds);
            timeval tv;
            tv.tv_sec = 0;
            tv.tv_usec = 200000;
            if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;

            sockaddr_in from = { 0 };
            int fromLen = (int)sizeof(from);
            int got = recvfrom(s, rxBuf, (int)sizeof(rxBuf) - 1, 0, (sockaddr*)&from, &fromLen);
            if (got <= 0) continue;
            rxBuf[got] = '\0';

            // 解析 BAIQIN_RC_REPLY|host|port
            if (strncmp(rxBuf, kReplyMagic, strlen(kReplyMagic)) != 0) continue;
            char* sep1 = strchr(rxBuf + strlen(kReplyMagic) + 1, '|');
            if (sep1 == NULL) continue;
            *sep1 = '\0';
            const char* hostUtf8 = rxBuf + strlen(kReplyMagic) + 1;
            const char* portStr = sep1 + 1;
            int port = atoi(portStr);
            if (port < 1 || port > 65535) continue;

            wchar_t ipW[32] = { 0 };
            InetNtopW(AF_INET, &from.sin_addr, ipW, 32);
            std::wstring ip = ipW;

            // 排除重复
            bool dup = false;
            for (const auto& d : *outList) {
                if (d.ip == ip) { dup = true; break; }
            }
            if (dup) continue;

            // TCP 校验确实在监听主远控端口
            if (!TcpCheckPort(ip, port, 500)) continue;

            DeviceInfo info;
            info.ip = ip;
            info.port = port;
            // 主机名 UTF-8 → UTF-16
            int wl = MultiByteToWideChar(CP_UTF8, 0, hostUtf8, -1, NULL, 0);
            if (wl > 1) {
                info.host.resize((size_t)wl - 1);
                MultiByteToWideChar(CP_UTF8, 0, hostUtf8, -1, &info.host[0], wl);
            }
            else {
                info.host = ip;
            }
            outList->push_back(info);
            foundIps.push_back(ip);
        }

        // ---- 4. TCP 兜底扫描: 直接探测 7281, 不依赖 UDP 应答/防火墙 ----
        const int kFallbackPort = 7281;
        std::vector<std::pair<SOCKET, ULONG>> pend;
        for (const auto& r : ranges) {
            ULONG span = r.bcast - r.net;
            ULONG end = (span > 4096) ? (r.net + 4096) : r.bcast;
            for (ULONG ip = r.net + 1; ip < end; ++ip) {
                if (ip == r.self) continue;
                sockaddr_in tmp;
                ZeroMemory(&tmp, sizeof(tmp));
                tmp.sin_addr.s_addr = htonl(ip);
                wchar_t ipW[32] = { 0 };
                InetNtopW(AF_INET, &tmp.sin_addr, ipW, 32);
                std::wstring ipStr = ipW;
                bool already = false;
                for (const auto& f : foundIps) {
                    if (f == ipStr) { already = true; break; }
                }
                if (already) continue;
                SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (c == INVALID_SOCKET) continue;
                u_long mode = 1;
                ioctlsocket(c, FIONBIO, &mode);
                sockaddr_in addr = { 0 };
                addr.sin_family = AF_INET;
                addr.sin_port = htons((u_short)kFallbackPort);
                addr.sin_addr.s_addr = htonl(ip);
                connect(c, (sockaddr*)&addr, (int)sizeof(addr));
                pend.push_back(std::make_pair(c, ip));
            }
        }
        // 仅当 select 报可写且 SO_ERROR==0 才算连通; 仍挂起的 socket 直接丢弃
        auto batchDeadline = GetTickCount64() + 800;
        while (!pend.empty() && GetTickCount64() < batchDeadline) {
            fd_set wfds;
            FD_ZERO(&wfds);
            for (const auto& p : pend) FD_SET(p.first, &wfds);
            timeval tv;
            tv.tv_sec = 0;
            tv.tv_usec = 100000;
            int n = select(0, NULL, &wfds, NULL, &tv);
            if (n <= 0) continue;

            std::vector<std::pair<SOCKET, ULONG>> kept;
            for (auto& p : pend) {
                if (FD_ISSET(p.first, &wfds)) {
                    int err = 0;
                    int len = (int)sizeof(err);
                    getsockopt(p.first, SOL_SOCKET, SO_ERROR, (char*)&err, &len);
                    if (err == 0) {
                        sockaddr_in tmp;
                        ZeroMemory(&tmp, sizeof(tmp));
                        tmp.sin_addr.s_addr = htonl(p.second);
                        wchar_t ipW[32] = { 0 };
                        InetNtopW(AF_INET, &tmp.sin_addr, ipW, 32);
                        DeviceInfo info;
                        info.ip = ipW;
                        info.port = kFallbackPort;
                        info.host = ipW;
                        outList->push_back(info);
                    }
                    closesocket(p.first);
                }
                else {
                    kept.push_back(p);
                }
            }
            pend = std::move(kept);
        }
        for (auto& p : pend) closesocket(p.first);

        closesocket(s);
        WSACleanup();

        PostMessageW(hWnd, WM_USER_DEVICES, 0, (LPARAM)outList);
        PostMessageW(hWnd, WM_USER_SCANNING, 0, 0);
        }).detach();
}

// ============================================================================
// 三、自绘分层窗口外壳 (极光冷彩渐变标题栏/阴影/拖动/缩放/DPI)
// ============================================================================
static const INT kTitleBarHeight = 40;
static const INT kButtonWidth = 46;
static const INT kResizeBorder = 6;
static const INT kMinPanelW = 420;
static const INT kMinPanelH = 340;
static const INT kShadowMargin = 24;
static const INT kShadowLayers = 8;
static const INT kShadowAlphaMax = 38;
static const INT kWin11Radius = 8;

static const Color kPalette[6] = {
    Color(166, 198, 242), Color(183, 216, 240), Color(230, 242, 154),
    Color(162, 232, 184), Color(143, 217, 210), Color(151, 169, 236)
};
static const INT kPaletteCount = 6;

enum CaptionButton { BtnNone = 0, BtnMin, BtnMax, BtnClose };

struct FrameData {
    HWND          hWnd;
    INT           dpi;
    bool          maximized;
    bool          isWin11;
    CaptionButton hover;
    INT           margin;
    INT           panelW;
    INT           panelH;
    Rect          btnMin;
    Rect          btnMax;
    Rect          btnClose;
    // ---- 业务状态 ----
    std::vector<DeviceInfo> devices;
    int           selected;
    bool          scanning;
    bool          scannedOnce;    // 是否已完成过至少一次扫描(区分初始提示与扫描后空结果)
    std::wstring  netText;
    std::wstring  statusText;
    std::wstring  lastScanText;
    RECT          btnRefresh;
    RECT          netChip;
    RECT          btnGear;
    std::vector<RECT> rows;
    // ---- 设备列表滚动 ----
    INT           scrollOff;       // 列表垂直滚动偏移(逻辑像素)
    INT           listTop;        // 可视列表区顶部
    INT           listBottom;     // 可视列表区底部(状态栏上方)
    INT           contentH;       // 全部设备内容总高
    bool          thumbDrag;      // 正在拖拽右侧滑块
    INT           dragGrabDy;      // 抓取点相对滑块顶部的偏移
    RECT          thumbRect;      // 当前滑块矩形(供命中)
    RECT          trackRect;      // 当前轨道矩形
    // ---- 浏览器设置浮层 ----
    bool          settingsOpen;
    int           hoverCtrl;      // 0=无, 1=刷新, 2=齿轮, 10+i=选项行, 20=自定义框, 21=浏览, 22=恢复, 23=保存, 24=取消, 30+i=设备行
    RECT          panelRect;
    RECT          optRows[5];
    RECT          customBox;
    RECT          btnBrowse;
    RECT          btnRestore;
    RECT          btnSave;
    RECT          btnCancel;
    int           selChoice;      // 面板内编辑中的选择, 保存时提交 g_cfg
    std::wstring  editCustom;
    // ---- 独立设置窗口(无最大化按钮) ----
    bool          settingsMode = false;
    int           selAdpMode = 0;     // 0=自动 1=手动
    std::vector<int> selAdpSel;       // 手动勾选的网卡下标(多选, 点选再点取消)
    std::vector<AdapterEntry> adapters;
    RECT          adpOptRows[2];       // 自动/手动 单选行
    RECT          adpRows[16];         // 网卡清单行(随滚动偏移)
    RECT          btnAdpRefresh;      // 重新自检网卡
    // 网卡清单滚动(多网卡时滚轮+右侧滑块拖拽)
    RECT          adpView;             // 清单可视裁剪区
    RECT          adpTrack;             // 右侧滑块轨道
    RECT          adpThumb;            // 滑块
    int           adpScroll = 0;        // 已滚动像素
    int           adpScrollMax = 0;     // 最大可滚像素
    bool          adpDrag = false;      // 正在拖拽滑块
    int           adpGrabDy = 0;       // 抓取点相对滑块顶部偏移
};

static const wchar_t kFrameClassName[] = L"BaiqinLanRcWebSvcFrameClass";

static INT ScaleByDpi(INT value, INT dpi) { return MulDiv(value, dpi, 96); }

static DWORD GetSystemBuildNumber(void) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) return 0;
    typedef LONG(WINAPI* PFN_RtlGetVersion)(OSVERSIONINFOW*);
    PFN_RtlGetVersion pfn = (PFN_RtlGetVersion)GetProcAddress(ntdll, "RtlGetVersion");
    if (pfn == NULL) return 0;
    OSVERSIONINFOW info;
    ZeroMemory(&info, sizeof(info));
    info.dwOSVersionInfoSize = sizeof(info);
    if (pfn(&info) == 0) return info.dwBuildNumber;
    return 0;
}

static void EnableDpiAwareness(void) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32 != NULL) {
        typedef BOOL(WINAPI* PFN_SetProcessDpiAwarenessContext)(DPI_AWARENESS_CONTEXT);
        PFN_SetProcessDpiAwarenessContext pfn =
            (PFN_SetProcessDpiAwarenessContext)GetProcAddress(user32, "SetProcessDpiAwarenessContext");
        if (pfn != NULL && pfn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return;
    }
    HMODULE shcore = LoadLibraryW(L"shcore.dll");
    if (shcore != NULL) {
        typedef HRESULT(WINAPI* PFN_SetProcessDpiAwareness)(int);
        PFN_SetProcessDpiAwareness pfn = (PFN_SetProcessDpiAwareness)GetProcAddress(shcore, "SetProcessDpiAwareness");
        if (pfn != NULL) pfn(2);
        FreeLibrary(shcore);
        return;
    }
    SetProcessDPIAware();
}

static void LayoutCaptionButtons(FrameData* data, INT panelWidth) {
    INT btnW = ScaleByDpi(kButtonWidth, data->dpi);
    INT titleH = ScaleByDpi(kTitleBarHeight, data->dpi);
    data->btnClose = Rect(panelWidth - btnW, 0, btnW, titleH);
    if (data->settingsMode) {
        // 设置窗口: 仅最小化 + 关闭, 不含最大化按钮
        data->btnMax = Rect(0, 0, 0, 0);
        data->btnMin = Rect(panelWidth - btnW * 2, 0, btnW, titleH);
    }
    else {
        data->btnMax = Rect(panelWidth - btnW * 2, 0, btnW, titleH);
        data->btnMin = Rect(panelWidth - btnW * 3, 0, btnW, titleH);
    }
}

static CaptionButton HitTestButton(const FrameData* data, INT x, INT y) {
    Point pt(x, y);
    if (data->btnClose.Contains(pt)) return BtnClose;
    if (data->btnMax.Contains(pt)) return BtnMax;
    if (data->btnMin.Contains(pt)) return BtnMin;
    return BtnNone;
}

static void AddRoundedRectPath(GraphicsPath& path, const RectF& rect, REAL radius) {
    if (radius <= 0.0f) { path.AddRectangle(rect); return; }
    REAL x = rect.X, y = rect.Y, w = rect.Width, h = rect.Height;
    REAL r = radius;
    if (r > w / 2.0f) r = w / 2.0f;
    if (r > h / 2.0f) r = h / 2.0f;
    path.AddArc(x, y, r, r, 180.0f, 90.0f);
    path.AddArc(x + w - r, y, r, r, 270.0f, 90.0f);
    path.AddArc(x + w - r, y + h - r, r, r, 0.0f, 90.0f);
    path.AddArc(x, y + h - r, r, r, 90.0f, 90.0f);
    path.CloseFigure();
}

static void DrawShadow(Graphics& graphics, const RectF& panel, REAL radius, INT margin, REAL yOffset) {
    for (INT i = kShadowLayers; i >= 1; --i) {
        REAL expand = (REAL)i / (REAL)kShadowLayers * (REAL)margin;
        INT alpha = (INT)((REAL)kShadowAlphaMax * (1.0f - (REAL)i / (REAL)kShadowLayers));
        if (alpha < 4) alpha = 4;
        RectF sh = panel;
        sh.Inflate(expand, expand);
        sh.Y += yOffset;
        GraphicsPath path;
        AddRoundedRectPath(path, sh, radius + expand);
        SolidBrush shadowBrush(Color(alpha, 45, 45, 45));
        graphics.FillPath(&shadowBrush, &path);
    }
}

static void DrawCaptionIcon(Graphics& graphics, const Rect& rect, CaptionButton button,
    CaptionButton hover, INT dpi) {
    bool isClose = (button == BtnClose);
    bool hot = (hover == button);
    if (hot) {
        Color hotColor = isClose ? Color(232, 17, 35) : Color(255, 255, 255, 170);
        SolidBrush hotBrush(hotColor);
        graphics.FillRectangle(&hotBrush, rect);
    }
    Color iconColor = (isClose && hot) ? Color(255, 255, 255) : Color(58, 63, 77);
    Pen iconPen(iconColor, 1.2f);
    iconPen.SetLineCap(LineCapFlat, LineCapFlat, DashCapFlat);
    INT cx = rect.GetLeft() + rect.Width / 2;
    INT cy = rect.GetTop() + rect.Height / 2;
    INT len = ScaleByDpi(10, dpi);
    INT half = len / 2;
    switch (button) {
    case BtnMin: graphics.DrawLine(&iconPen, cx - half, cy, cx + half, cy); break;
    case BtnMax: graphics.DrawRectangle(&iconPen, cx - half, cy - half, len, len); break;
    case BtnClose:
        graphics.DrawLine(&iconPen, cx - half, cy - half, cx + half, cy + half);
        graphics.DrawLine(&iconPen, cx + half, cy - half, cx - half, cy + half);
        break;
    default: break;
    }
}

// 业务布局: 工具栏 / 设备行 / 状态栏 命中矩形
static void LayoutBusiness(FrameData* data) {
    INT dpi = data->dpi;
    INT pad = ScaleByDpi(20, dpi);
    INT titleH = ScaleByDpi(kTitleBarHeight, dpi);
    INT rowH = ScaleByDpi(64, dpi);
    INT gap = ScaleByDpi(10, dpi);

    // 刷新按钮 (右上角)
    INT btnW = ScaleByDpi(110, dpi);
    INT btnH = ScaleByDpi(32, dpi);
    data->btnRefresh.left = data->panelW - pad - btnW;
    data->btnRefresh.top = titleH + ScaleByDpi(12, dpi);
    data->btnRefresh.right = data->btnRefresh.left + btnW;
    data->btnRefresh.bottom = data->btnRefresh.top + btnH;

    // 浏览器设置按钮 (刷新按钮左侧)
    data->btnGear.left = data->btnRefresh.left - btnW - ScaleByDpi(12, dpi);
    data->btnGear.top = data->btnRefresh.top;
    data->btnGear.right = data->btnGear.left + btnW;
    data->btnGear.bottom = data->btnRefresh.bottom;

    // 本机联网状态徽标 (设置按钮左侧)
    INT chipW = ScaleByDpi(230, dpi);
    data->netChip.left = data->btnGear.left - chipW - ScaleByDpi(12, dpi);
    data->netChip.top = data->btnRefresh.top;
    data->netChip.right = data->netChip.left + chipW;
    data->netChip.bottom = data->btnRefresh.bottom;

    // 设备行 (逻辑坐标, 绘制/命中时再叠加 scrollOff)
    data->rows.clear();
    INT y = titleH + ScaleByDpi(56, dpi);
    INT y0 = y;
    INT listW = data->panelW - 2 * pad;
    for (size_t i = 0; i < data->devices.size(); ++i) {
        RECT r;
        r.left = pad;
        r.top = y;
        r.right = pad + listW;
        r.bottom = y + rowH;
        data->rows.push_back(r);
        y += rowH + gap;
    }
    // 可视列表区与滚动范围
    INT statusH = ScaleByDpi(34, dpi);
    data->listTop = y0;
    data->listBottom = data->panelH - statusH - ScaleByDpi(6, dpi);
    data->contentH = y - y0;
    INT viewH = data->listBottom - data->listTop;
    INT maxOff = (data->contentH > viewH) ? (data->contentH - viewH) : 0;
    if (data->scrollOff < 0) data->scrollOff = 0;
    if (data->scrollOff > maxOff) data->scrollOff = maxOff;
    LayoutCaptionButtons(data, data->panelW);
}

// 浏览器设置浮层布局 (panel 局部坐标)
static void LayoutSettings(FrameData* data) {
    INT dpi = data->dpi;
    INT pw = ScaleByDpi(380, dpi);
    INT px = (data->panelW - pw) / 2;
    INT py = ScaleByDpi(48, dpi);
    data->panelRect.left = px;
    data->panelRect.top = py;
    data->panelRect.right = px + pw;
    data->panelRect.bottom = py + ScaleByDpi(250, dpi); // 占位, 末尾按实际内容收紧

    INT pad = ScaleByDpi(18, dpi);
    INT x = px + pad;
    INT w = pw - 2 * pad;
    INT y = py + ScaleByDpi(56, dpi);
    INT rowH = ScaleByDpi(44, dpi);
    INT gap = ScaleByDpi(8, dpi);
    for (int i = 0; i < 2; ++i) {
        data->optRows[i].left = x;
        data->optRows[i].top = y;
        data->optRows[i].right = x + w;
        data->optRows[i].bottom = y + rowH;
        y += rowH + gap;
    }
    // 自定义路径输入框 (跟随 Custom 选项行下方)
    data->customBox.left = x;
    data->customBox.top = y + ScaleByDpi(2, dpi);
    data->customBox.right = x + w - ScaleByDpi(96, dpi);
    data->customBox.bottom = data->customBox.top + ScaleByDpi(32, dpi);
    data->btnBrowse.left = data->customBox.right + ScaleByDpi(8, dpi);
    data->btnBrowse.top = data->customBox.top;
    data->btnBrowse.right = x + w;
    data->btnBrowse.bottom = data->customBox.bottom;

    // 底部圆形纯图标按钮, 右对齐并排: 取消(X) / 恢复(回转) / 保存(对勾)
    INT btnD = ScaleByDpi(38, dpi);
    INT by = data->customBox.bottom + ScaleByDpi(14, dpi);
    INT btnGap = ScaleByDpi(14, dpi);
    INT rightEdge = x + w;
    data->btnSave.left = rightEdge - btnD;
    data->btnSave.top = by;
    data->btnSave.right = rightEdge;
    data->btnSave.bottom = by + btnD;
    data->btnRestore.left = data->btnSave.left - btnGap - btnD;
    data->btnRestore.top = by;
    data->btnRestore.right = data->btnRestore.left + btnD;
    data->btnRestore.bottom = by + btnD;
    data->btnCancel.left = data->btnRestore.left - btnGap - btnD;
    data->btnCancel.top = by;
    data->btnCancel.right = data->btnCancel.left + btnD;
    data->btnCancel.bottom = by + btnD;

    // 按实际内容收紧卡片高度, 底部仅留小间距, 不再留白
    data->panelRect.bottom = data->btnSave.bottom + ScaleByDpi(20, dpi);
}

// 取系统 UI 消息字体: 跟随 Windows 系统字体, 不写死微软雅黑
static void GetSystemUiLogFont(LOGFONTW& lf) {
    ZeroMemory(&lf, sizeof(lf));
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof(ncm));
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        lf = ncm.lfMessageFont;
    }
    else {
        lf.lfHeight = -12;
    }
}

// 绘制一段宽字符串
static void DrawPanelText(Graphics& g, const std::wstring& text, REAL x, REAL y, REAL w, REAL h,
    Color color, INT size, bool bold, bool center = false, bool noWrap = false) {
    LOGFONTW lf;
    GetSystemUiLogFont(lf);
    lf.lfHeight = -size;                 // 保留现有设计字号
    lf.lfWeight = bold ? FW_BOLD : FW_NORMAL;
    HDC hdcFont = GetDC(NULL);
    Font font(hdcFont, &lf);
    ReleaseDC(NULL, hdcFont);
    SolidBrush brush(color);
    RectF rc(x, y, w, h);
    StringFormat sf;
    sf.SetTrimming(StringTrimmingEllipsisWord);
    if (noWrap) sf.SetFormatFlags(StringFormatFlagsNoWrap);
    if (center) {
        sf.SetAlignment(StringAlignmentCenter);
        sf.SetLineAlignment(StringAlignmentCenter);
    }
    g.DrawString(text.c_str(), -1, &font, rc, &sf, &brush);
}

// 浏览器候选(检测/展示用), 实现辅助函数见后文
struct BrowserCandidate {
    const wchar_t* name;
    const wchar_t* paths[2];
    std::wstring   exe;
    bool           found;
};
static BrowserCandidate g_browsers[3] = {
    { L"Microsoft Edge",  { L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                           L"C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe" }, L"", false },
    { L"Google Chrome",   { L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                           L"C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe" }, L"", false },
    { L"Mozilla Firefox",{ L"C:\\Program Files\\Mozilla Firefox\\firefox.exe",
                           L"C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe" }, L"", false }
};
static struct {
    int          choice = 0;
    std::wstring custom;
} g_cfg;

static std::wstring g_sysDefaultProg;
// 命令行参数 --settings / /settings / -settings: 启动即打开浏览器设置界面(便于自动化调试)
static bool g_openSettingsOnStart = false;
static HWND g_hwndSettings = NULL;   // 独立设置窗口句柄, 防止重复打开

// 前向声明: 创建独立设置窗口
static HWND BaiqinCreateFrameWindow(HINSTANCE hInstance, INT width, INT height, int nCmdShow, bool settingsMode);

// 绘制浏览器设置浮层
static void DrawSettingsPanel(Graphics& graphics, FrameData* data) {
    if (!data->settingsOpen) return;
    INT dpi = data->dpi;

    // 卡片底
    GraphicsPath card;
    RectF cr((REAL)data->panelRect.left, (REAL)data->panelRect.top,
        (REAL)(data->panelRect.right - data->panelRect.left),
        (REAL)(data->panelRect.bottom - data->panelRect.top));
    AddRoundedRectPath(card, cr, 14.0f);
    SolidBrush cardBg(Color(255, 255, 255));
    graphics.FillPath(&cardBg, &card);
    Pen cardPen(Color(226, 231, 244), 1.0f);
    graphics.DrawPath(&cardPen, &card);

    INT pad = ScaleByDpi(18, dpi);
    INT x = data->panelRect.left + pad;
    INT w = data->panelRect.right - data->panelRect.left - 2 * pad;

    DrawPanelText(graphics, L"浏览器打开方式", (REAL)x, (REAL)(data->panelRect.top + ScaleByDpi(16, dpi)),
        (REAL)w, 24, Color(31, 36, 48), 16, true, true);

    const wchar_t* labels[2] = {
        L"跟随系统默认(推荐)", L"自定义程序路径"
    };
    for (int i = 0; i < 2; ++i) {
        RECT r = data->optRows[i];
        bool sel = (data->selChoice == i);
        bool hot = (data->hoverCtrl == 10 + i);
        GraphicsPath op;
        RectF orr((REAL)r.left, (REAL)r.top, (REAL)(r.right - r.left), (REAL)(r.bottom - r.top));
        AddRoundedRectPath(op, orr, 10.0f);
        Color bg = sel ? Color(234, 242, 255) : (hot ? Color(232, 240, 254) : Color(255, 255, 255));
        SolidBrush ob(bg); graphics.FillPath(&ob, &op);
        Pen open(sel ? Color(188, 214, 247) : (hot ? Color(147, 186, 240) : Color(230, 233, 242)), 1.0f);
        graphics.DrawPath(&open, &op);

        // 单选圈
        INT cx = r.left + 18, cy = (r.top + r.bottom) / 2;
        Pen circlePen(Color(sel ? 59 : 150, sel ? 130 : 160, sel ? 246 : 175), 1.4f);
        graphics.DrawEllipse(&circlePen, (REAL)(cx - 8), (REAL)(cy - 8), 16.0f, 16.0f);
        if (sel) {
            SolidBrush dot(Color(59, 130, 246));
            graphics.FillEllipse(&dot, (REAL)(cx - 4), (REAL)(cy - 4), 8.0f, 8.0f);
        }
        DrawPanelText(graphics, labels[i], (REAL)(r.left + 36), (REAL)r.top, (REAL)(r.right - r.left - 36),
            (REAL)(r.bottom - r.top), Color(31, 36, 48), 13, false, true);
    }

    // 自定义路径框 + 浏览
    {
        bool hot = (data->hoverCtrl == 20);
        GraphicsPath cb;
        RectF box((REAL)data->customBox.left, (REAL)data->customBox.top,
            (REAL)(data->customBox.right - data->customBox.left), (REAL)(data->customBox.bottom - data->customBox.top));
        AddRoundedRectPath(cb, box, 9.0f);
        SolidBrush cbg(hot ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillPath(&cbg, &cb);
        Pen cp(hot ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawPath(&cp, &cb);
        DrawPanelText(graphics, data->editCustom.empty() ? L"选择或粘贴浏览器 exe 路径" : data->editCustom.c_str(),
            box.X + 10, box.Y, box.Width - 16, box.Height,
            data->editCustom.empty() ? Color(160, 166, 178) : Color(31, 36, 48), 12, false, true, true);

        bool bh = (data->hoverCtrl == 21);
        GraphicsPath bb;
        RectF br((REAL)data->btnBrowse.left, (REAL)data->btnBrowse.top,
            (REAL)(data->btnBrowse.right - data->btnBrowse.left), (REAL)(data->btnBrowse.bottom - data->btnBrowse.top));
        AddRoundedRectPath(bb, br, 9.0f);
        SolidBrush bbg(bh ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillPath(&bbg, &bb);
        Pen bp(bh ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawPath(&bp, &bb);
        DrawPanelText(graphics, L"浏览…", br.X, br.Y, br.Width, br.Height,
            bh ? Color(37, 99, 235) : Color(90, 97, 114), 12, false, true);
    }

    // 取消(X) / 恢复(回转) / 保存(对勾): 圆形纯图标按钮, 无文字
    {
        bool ch = (data->hoverCtrl == 24);
        RectF cc((REAL)data->btnCancel.left, (REAL)data->btnCancel.top,
            (REAL)(data->btnCancel.right - data->btnCancel.left), (REAL)(data->btnCancel.bottom - data->btnCancel.top));
        SolidBrush cbg(ch ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillEllipse(&cbg, cc);
        Pen cpen(ch ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawEllipse(&cpen, cc);
        // 叉号(取消)图标
        REAL ccx = cc.X + cc.Width / 2.0f;
        REAL ccy = cc.Y + cc.Height / 2.0f;
        Pen cip(ch ? Color(37, 99, 235) : Color(90, 97, 114), 1.8f);
        graphics.DrawLine(&cip, ccx - 5.0f, ccy - 5.0f, ccx + 5.0f, ccy + 5.0f);
        graphics.DrawLine(&cip, ccx + 5.0f, ccy - 5.0f, ccx - 5.0f, ccy + 5.0f);

        bool rh = (data->hoverCtrl == 22);
        RectF rr((REAL)data->btnRestore.left, (REAL)data->btnRestore.top,
            (REAL)(data->btnRestore.right - data->btnRestore.left), (REAL)(data->btnRestore.bottom - data->btnRestore.top));
        SolidBrush rb(rh ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillEllipse(&rb, rr);
        Pen rpen(rh ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawEllipse(&rpen, rr);
        // 回转(重置)箭头图标: 圆弧 + 末端箭头, 完整不裁切
        REAL rcx = rr.X + rr.Width / 2.0f;
        REAL rcy = rr.Y + rr.Height / 2.0f;
        REAL rr2 = 7.0f;
        Pen rip(rh ? Color(37, 99, 235) : Color(90, 97, 114), 1.8f);
        // 近整圈圆弧(顶部留缺口), 末端在 50° 处, 箭头尖落在缺口右上角
        graphics.DrawArc(&rip, rcx - rr2, rcy - rr2, 2.0f * rr2, 2.0f * rr2, 130.0f, 280.0f);
        REAL ex = rcx + rr2 * 0.643f;   // cos50°
        REAL ey = rcy + rr2 * 0.766f;   // sin50°
        graphics.DrawLine(&rip, ex, ey, ex - 4.0f, ey - 1.0f);
        graphics.DrawLine(&rip, ex, ey, ex - 1.0f, ey - 4.5f);

        bool sh = (data->hoverCtrl == 23);
        RectF sr((REAL)data->btnSave.left, (REAL)data->btnSave.top,
            (REAL)(data->btnSave.right - data->btnSave.left), (REAL)(data->btnSave.bottom - data->btnSave.top));
        SolidBrush sb(sh ? Color(37, 99, 235) : Color(59, 130, 246));
        graphics.FillEllipse(&sb, sr);
        // 对勾(保存)图标
        REAL scx = sr.X + sr.Width / 2.0f;
        REAL scy = sr.Y + sr.Height / 2.0f;
        Pen wp(Color(255, 255, 255), 2.0f);
        graphics.DrawLine(&wp, scx - 7.0f, scy + 1.0f, scx - 2.0f, scy + 6.0f);
        graphics.DrawLine(&wp, scx - 2.0f, scy + 6.0f, scx + 8.0f, scy - 6.0f);
    }
}

// ============================================================================
// 独立设置窗口布局与绘制(浏览器打开方式 + 网卡选择; 无最大化按钮)
// ============================================================================
static void LayoutSettingsWindow(FrameData* data) {
    INT dpi = data->dpi;
    INT pad = ScaleByDpi(18, dpi);
    INT x = pad;
    INT w = data->panelW - 2 * pad;
    INT titleH = ScaleByDpi(kTitleBarHeight, dpi);
    INT y = titleH + ScaleByDpi(46, dpi);
    INT rowH = ScaleByDpi(44, dpi);
    INT gap = ScaleByDpi(8, dpi);

    // ---- 浏览器打开方式: 两个单选行 ----
    for (int i = 0; i < 2; ++i) {
        data->optRows[i].left = x;
        data->optRows[i].top = y;
        data->optRows[i].right = x + w;
        data->optRows[i].bottom = y + rowH;
        y += rowH + gap;
    }
    // 自定义路径框 + 浏览
    data->customBox.left = x;
    data->customBox.top = y + ScaleByDpi(2, dpi);
    data->customBox.right = x + w - ScaleByDpi(96, dpi);
    data->customBox.bottom = data->customBox.top + ScaleByDpi(32, dpi);
    data->btnBrowse.left = data->customBox.right + ScaleByDpi(8, dpi);
    data->btnBrowse.top = data->customBox.top;
    data->btnBrowse.right = x + w;
    data->btnBrowse.bottom = data->customBox.bottom;

    // ---- 网卡选择: 自动/手动 单选行 ----
    y = data->customBox.bottom + ScaleByDpi(36, dpi);
    for (int i = 0; i < 2; ++i) {
        data->adpOptRows[i].left = x;
        data->adpOptRows[i].top = y;
        data->adpOptRows[i].right = x + w;
        data->adpOptRows[i].bottom = y + rowH;
        y += rowH + gap;
    }

    // 网卡清单可视区: 手动单选行下方, 固定高度, 超出可滚动
    INT listTop = y;
    INT listH = ScaleByDpi(180, dpi);
    INT listBottom = listTop + listH;
    data->adpView = RECT{ x, listTop, x + w, listBottom };

    INT adpRowH = ScaleByDpi(66, dpi);
    INT adpGap = ScaleByDpi(8, dpi);
    int n = (int)data->adapters.size();
    if (n > 16) n = 16;
    INT contentH = n > 0 ? n * (adpRowH + adpGap) - adpGap : 0;
    data->adpScrollMax = (contentH > listH) ? (contentH - listH) : 0;
    if (data->adpScroll < 0) data->adpScroll = 0;
    if (data->adpScroll > data->adpScrollMax) data->adpScroll = data->adpScrollMax;

    for (int i = 0; i < 16; ++i) {
        if (i < n) {
            INT rowTop = listTop + i * (adpRowH + adpGap) - data->adpScroll;
            data->adpRows[i] = RECT{ x, rowTop, x + w, rowTop + adpRowH };
        }
        else {
            data->adpRows[i] = RECT{ 0,0,0,0 };
        }
    }

    // 重新自检按钮(小圆钮)固定在清单下方左侧
    data->btnAdpRefresh.left = x;
    data->btnAdpRefresh.top = listBottom + ScaleByDpi(16, dpi);
    data->btnAdpRefresh.right = data->btnAdpRefresh.left + ScaleByDpi(30, dpi);
    data->btnAdpRefresh.bottom = data->btnAdpRefresh.top + ScaleByDpi(30, dpi);
    INT refreshCenterY = data->btnAdpRefresh.top + ScaleByDpi(15, dpi);

    // 右侧滑块轨道/滑块(仅内容超出可视区时显示)
    if (data->adpScrollMax > 0) {
        INT trackW = ScaleByDpi(10, dpi);
        data->adpTrack = RECT{ x + w - trackW, listTop, x + w, listBottom };
        REAL thumbH = (REAL)listH * (REAL)listH / (REAL)contentH;
        REAL span = (REAL)listH - thumbH;
        REAL thumbTop = listTop + (span > 0.0f ? (REAL)data->adpScroll * span / (REAL)data->adpScrollMax : 0.0f);
        data->adpThumb = RECT{ x + w - trackW, (INT)thumbTop, x + w, (INT)(thumbTop + thumbH) };
    }
    else {
        data->adpTrack = RECT{ 0,0,0,0 };
        data->adpThumb = RECT{ 0,0,0,0 };
    }

    // ---- 底部圆形按钮: 取消(X) / 恢复(回转) / 保存(对勾), 与自检圆钮垂直居中对齐 ----
    INT btnD = ScaleByDpi(38, dpi);
    INT btnGap = ScaleByDpi(14, dpi);
    INT rightEdge = x + w;
    INT btnTop = refreshCenterY - btnD / 2;
    data->btnSave.left = rightEdge - btnD;
    data->btnSave.top = btnTop;
    data->btnSave.right = rightEdge;
    data->btnSave.bottom = btnTop + btnD;
    data->btnRestore.left = data->btnSave.left - btnGap - btnD;
    data->btnRestore.top = btnTop;
    data->btnRestore.right = data->btnRestore.left + btnD;
    data->btnRestore.bottom = btnTop + btnD;
    data->btnCancel.left = data->btnRestore.left - btnGap - btnD;
    data->btnCancel.top = btnTop;
    data->btnCancel.right = data->btnCancel.left + btnD;
    data->btnCancel.bottom = btnTop + btnD;
}

// 绘制一个通用单选行(选中/悬停)
static void DrawRadioRow(Graphics& g, const RECT& r, const std::wstring& label,
    bool sel, bool hot, INT dpi) {
    GraphicsPath op;
    RectF orr((REAL)r.left, (REAL)r.top, (REAL)(r.right - r.left), (REAL)(r.bottom - r.top));
    AddRoundedRectPath(op, orr, 10.0f);
    Color bg = sel ? Color(234, 242, 255) : (hot ? Color(232, 240, 254) : Color(255, 255, 255));
    SolidBrush ob(bg); g.FillPath(&ob, &op);
    Pen open(sel ? Color(188, 214, 247) : (hot ? Color(147, 186, 240) : Color(230, 233, 242)), 1.0f);
    g.DrawPath(&open, &op);
    INT cx = r.left + 18, cy = (r.top + r.bottom) / 2;
    Pen circlePen(Color(sel ? 59 : 150, sel ? 130 : 160, sel ? 246 : 175), 1.4f);
    g.DrawEllipse(&circlePen, (REAL)(cx - 8), (REAL)(cy - 8), 16.0f, 16.0f);
    if (sel) { SolidBrush dot(Color(59, 130, 246)); g.FillEllipse(&dot, (REAL)(cx - 4), (REAL)(cy - 4), 8.0f, 8.0f); }
    DrawPanelText(g, label, (REAL)(r.left + 36), (REAL)r.top, (REAL)(r.right - r.left - 36),
        (REAL)(r.bottom - r.top), Color(31, 36, 48), 13, false, true);
}

static void DrawSettingsWindow(Graphics& graphics, FrameData* data) {
    INT dpi = data->dpi;
    INT pad = ScaleByDpi(18, dpi);
    INT x = pad;
    INT w = data->panelW - 2 * pad;

    // 卡片底
    GraphicsPath card;
    RectF cr(0.0f, (REAL)(ScaleByDpi(kTitleBarHeight, dpi) + ScaleByDpi(10, dpi)),
        (REAL)data->panelW, (REAL)(data->panelH - ScaleByDpi(kTitleBarHeight, dpi) - ScaleByDpi(10, dpi)));
    AddRoundedRectPath(card, cr, 14.0f);
    SolidBrush cardBg(Color(255, 255, 255));
    graphics.FillPath(&cardBg, &card);
    Pen cardPen(Color(226, 231, 244), 1.0f);
    graphics.DrawPath(&cardPen, &card);

    // 区块标题
    DrawPanelText(graphics, L"浏览器打开方式", (REAL)x, (REAL)(data->optRows[0].top - ScaleByDpi(26, dpi)),
        (REAL)w, 24, Color(31, 36, 48), 16, true, true);

    // 浏览器两个单选
    const wchar_t* labels[2] = { L"跟随系统默认(推荐)", L"自定义程序路径" };
    for (int i = 0; i < 2; ++i)
        DrawRadioRow(graphics, data->optRows[i], labels[i], data->selChoice == i, data->hoverCtrl == 10 + i, dpi);

    // 自定义路径框 + 浏览
    {
        bool hot = (data->hoverCtrl == 20);
        GraphicsPath cb;
        RectF box((REAL)data->customBox.left, (REAL)data->customBox.top,
            (REAL)(data->customBox.right - data->customBox.left), (REAL)(data->customBox.bottom - data->customBox.top));
        AddRoundedRectPath(cb, box, 9.0f);
        SolidBrush cbg(hot ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillPath(&cbg, &cb);
        Pen cp(hot ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawPath(&cp, &cb);
        DrawPanelText(graphics, data->editCustom.empty() ? L"选择或粘贴浏览器 exe 路径" : data->editCustom.c_str(),
            box.X + 10, box.Y, box.Width - 16, box.Height,
            data->editCustom.empty() ? Color(160, 166, 178) : Color(31, 36, 48), 12, false, true, true);
        bool bh = (data->hoverCtrl == 21);
        GraphicsPath bb;
        RectF br((REAL)data->btnBrowse.left, (REAL)data->btnBrowse.top,
            (REAL)(data->btnBrowse.right - data->btnBrowse.left), (REAL)(data->btnBrowse.bottom - data->btnBrowse.top));
        AddRoundedRectPath(bb, br, 9.0f);
        SolidBrush bbg(bh ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillPath(&bbg, &bb);
        Pen bp(bh ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawPath(&bp, &bb);
        DrawPanelText(graphics, L"浏览…", br.X, br.Y, br.Width, br.Height,
            bh ? Color(37, 99, 235) : Color(90, 97, 114), 12, false, true);
    }

    // ---- 网卡选择区块标题 ----
    DrawPanelText(graphics, L"网卡选择（多网卡时指定扫描用网卡）",
        (REAL)x, (REAL)(data->adpOptRows[0].top - ScaleByDpi(26, dpi)),
        (REAL)w, 24, Color(31, 36, 48), 16, true, true);

    DrawRadioRow(graphics, data->adpOptRows[0], L"自动选择（推荐）：自检可用物理网卡",
        data->selAdpMode == 0, data->hoverCtrl == 40, dpi);
    DrawRadioRow(graphics, data->adpOptRows[1], L"手动选择网卡：固定指定扫描网卡",
        data->selAdpMode == 1, data->hoverCtrl == 41, dpi);

    // 网卡清单(裁剪到可视区, 多网卡滚轮+滑块滚动)
    bool manual = (data->selAdpMode == 1);
    if (data->adpScrollMax > 0) {
        RectF vf((REAL)data->adpView.left, (REAL)data->adpView.top,
            (REAL)(data->adpView.right - data->adpView.left),
            (REAL)(data->adpView.bottom - data->adpView.top));
        graphics.SetClip(vf);
    }
    for (int i = 0; i < (int)data->adapters.size() && i < 16; ++i) {
        const AdapterEntry& e = data->adapters[i];
        RECT r = data->adpRows[i];
        if (data->adpTrack.right > data->adpTrack.left)
            r.right = data->adpTrack.left - ScaleByDpi(8, dpi);
        bool sel = false;
        if (manual) for (int s : data->selAdpSel) if (s == i) { sel = true; break; }
        bool hot = (data->hoverCtrl == 50 + i);
        bool rowHot = hot;
        GraphicsPath ap;
        RectF ar((REAL)r.left, (REAL)r.top, (REAL)(r.right - r.left), (REAL)(r.bottom - r.top));
        AddRoundedRectPath(ap, ar, 10.0f);
        Color bg = sel ? Color(234, 242, 255) : (rowHot ? Color(232, 240, 254) : Color(255, 255, 255));
        if (!e.available) bg = Color(246, 247, 249);
        SolidBrush ab(bg); graphics.FillPath(&ab, &ap);
        Pen apen(sel ? Color(147, 186, 240) : (rowHot ? Color(147, 186, 240) : Color(230, 233, 242)), 1.0f);
        graphics.DrawPath(&apen, &ap);

        // 左侧类型标签(有线 / WiFi / 虚拟 / 断开), 替代 emoji 避免缺字形
        const wchar_t* tag; Color tagBg, tagFg;
        if (e.virtual_) { tag = L"虚拟"; tagBg = Color(243, 238, 251); tagFg = Color(139, 92, 246); }
        else if (e.ifType == IF_TYPE_IEEE80211) { tag = L"WiFi"; tagBg = Color(232, 246, 238); tagFg = Color(22, 163, 74); }
        else if (!e.connected || e.ip.empty()) { tag = L"断开"; tagBg = Color(240, 241, 244); tagFg = Color(154, 162, 179); }
        else { tag = L"有线"; tagBg = Color(234, 242, 255); tagFg = Color(37, 99, 235); }
        GraphicsPath tagp;
        RectF tagRect((REAL)(r.left + 10), (REAL)(r.top + 12), (REAL)ScaleByDpi(46, dpi), (REAL)ScaleByDpi(22, dpi));
        AddRoundedRectPath(tagp, tagRect, 6.0f);
        SolidBrush tagb(tagBg); graphics.FillPath(&tagb, &tagp);
        DrawPanelText(graphics, tag, tagRect.X, tagRect.Y, tagRect.Width, tagRect.Height, tagFg, 11, true, true);

        // 名称 + 描述 + meta, 三行不重叠
        INT tx = r.left + ScaleByDpi(66, dpi);
        INT tw = r.right - tx - ScaleByDpi(96, dpi);
        DrawPanelText(graphics, e.name, (REAL)tx, (REAL)(r.top + 8), (REAL)tw, 20, Color(31, 36, 48), 13, true);
        DrawPanelText(graphics, e.desc, (REAL)tx, (REAL)(r.top + 30), (REAL)tw, 16, Color(139, 146, 163), 11, false);
        std::wstring meta = L"IPv4 " + (e.ip.empty() ? L"—" : e.ip);
        if (!e.gw.empty()) meta += L"　网关 " + e.gw;
        if (!e.ssid.empty()) meta += L"　WiFi " + e.ssid;
        DrawPanelText(graphics, meta, (REAL)tx, (REAL)(r.bottom - 18), (REAL)tw, 16, Color(139, 146, 163), 11, false);

        // 徽标
        std::wstring badge; Color bColor;
        if (e.virtual_) { badge = L"虚拟网卡"; bColor = Color(139, 92, 246); }
        else if (!e.connected || e.ip.empty()) { badge = L"已断开"; bColor = Color(154, 162, 179); }
        else { badge = L"已连接"; bColor = Color(22, 163, 74); }
        DrawPanelText(graphics, badge, (REAL)(r.right - 96), (REAL)r.top, 84, (REAL)(r.bottom - r.top),
            bColor, 12, false, true);

        // 多选勾选框(手动模式): 已勾选蓝色实心带白勾, 未勾选白底蓝边
        if (manual) {
            int cy = (r.top + r.bottom) / 2;
            GraphicsPath boxp;
            RectF box((REAL)(r.right - 30), (REAL)(cy - 10), 20.0f, 20.0f);
            AddRoundedRectPath(boxp, box, 5.0f);
            SolidBrush boxb(sel ? Color(37, 99, 235) : Color(255, 255, 255));
            graphics.FillPath(&boxb, &boxp);
            Pen boxpen(sel ? Color(37, 99, 235) : Color(148, 163, 190), 1.2f);
            graphics.DrawPath(&boxpen, &boxp);
            if (sel) {
                GraphicsPath ck;
                ck.AddLine(box.X + 5.0f, box.Y + 10.5f, box.X + 8.5f, box.Y + 14.5f);
                ck.AddLine(box.X + 8.5f, box.Y + 14.5f, box.X + 15.5f, box.Y + 6.0f);
                Pen ckpen(Color(255, 255, 255), 2.2f);
                graphics.DrawPath(&ckpen, &ck);
            }
        }
    }
    if (data->adpScrollMax > 0) graphics.ResetClip();

    // 右侧滑块轨道 + 滑块(内容超出可视区时)
    if (data->adpScrollMax > 0) {
        GraphicsPath tp;
        RectF tf((REAL)data->adpTrack.left, (REAL)data->adpTrack.top,
            (REAL)(data->adpTrack.right - data->adpTrack.left),
            (REAL)(data->adpTrack.bottom - data->adpTrack.top));
        AddRoundedRectPath(tp, tf, 5.0f);
        SolidBrush tbg(Color(238, 240, 245));
        graphics.FillPath(&tbg, &tp);
        GraphicsPath thp;
        RectF th((REAL)data->adpThumb.left, (REAL)data->adpThumb.top,
            (REAL)(data->adpThumb.right - data->adpThumb.left),
            (REAL)(data->adpThumb.bottom - data->adpThumb.top));
        AddRoundedRectPath(thp, th, 5.0f);
        SolidBrush thb(data->adpDrag ? Color(160, 176, 208) : Color(196, 206, 224));
        graphics.FillPath(&thb, &thp);
    }

    // 重新自检按钮
    {
        bool rh = (data->hoverCtrl == 42);
        RectF rr((REAL)data->btnAdpRefresh.left, (REAL)data->btnAdpRefresh.top,
            (REAL)(data->btnAdpRefresh.right - data->btnAdpRefresh.left),
            (REAL)(data->btnAdpRefresh.bottom - data->btnAdpRefresh.top));
        SolidBrush rb(rh ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillEllipse(&rb, rr);
        Pen rpen(rh ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawEllipse(&rpen, rr);
        DrawPanelText(graphics, L"??", rr.X, rr.Y, rr.Width, rr.Height,
            rh ? Color(37, 99, 235) : Color(90, 97, 114), 16, false, true);
        DrawPanelText(graphics, L"重新自检本机网卡",
            (REAL)(data->btnAdpRefresh.right + 10), rr.Y, 160, rr.Height,
            Color(139, 146, 163), 12, false);
    }

    // 底部圆形按钮: 取消(X) / 恢复(回转) / 保存(对勾)
    {
        bool ch = (data->hoverCtrl == 24);
        RectF cc((REAL)data->btnCancel.left, (REAL)data->btnCancel.top,
            (REAL)(data->btnCancel.right - data->btnCancel.left), (REAL)(data->btnCancel.bottom - data->btnCancel.top));
        SolidBrush cbg(ch ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillEllipse(&cbg, cc);
        Pen cpen(ch ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawEllipse(&cpen, cc);
        REAL ccx = cc.X + cc.Width / 2.0f, ccy = cc.Y + cc.Height / 2.0f;
        Pen cip(ch ? Color(37, 99, 235) : Color(90, 97, 114), 1.8f);
        graphics.DrawLine(&cip, ccx - 5.0f, ccy - 5.0f, ccx + 5.0f, ccy + 5.0f);
        graphics.DrawLine(&cip, ccx + 5.0f, ccy - 5.0f, ccx - 5.0f, ccy + 5.0f);

        bool rh = (data->hoverCtrl == 22);
        RectF rr((REAL)data->btnRestore.left, (REAL)data->btnRestore.top,
            (REAL)(data->btnRestore.right - data->btnRestore.left), (REAL)(data->btnRestore.bottom - data->btnRestore.top));
        SolidBrush rbh(rh ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillEllipse(&rbh, rr);
        Pen rpen(rh ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawEllipse(&rpen, rr);
        REAL rcx = rr.X + rr.Width / 2.0f, rcy = rr.Y + rr.Height / 2.0f;
        REAL rr2 = 7.0f;
        Pen rip(rh ? Color(37, 99, 235) : Color(90, 97, 114), 1.8f);
        graphics.DrawArc(&rip, rcx - rr2, rcy - rr2, 2.0f * rr2, 2.0f * rr2, 130.0f, 280.0f);
        REAL ex = rcx + rr2 * 0.643f, ey = rcy + rr2 * 0.766f;
        graphics.DrawLine(&rip, ex, ey, ex - 4.0f, ey - 1.0f);
        graphics.DrawLine(&rip, ex, ey, ex - 1.0f, ey - 4.5f);

        bool sh = (data->hoverCtrl == 23);
        RectF sr((REAL)data->btnSave.left, (REAL)data->btnSave.top,
            (REAL)(data->btnSave.right - data->btnSave.left), (REAL)(data->btnSave.bottom - data->btnSave.top));
        SolidBrush sb(sh ? Color(37, 99, 235) : Color(59, 130, 246));
        graphics.FillEllipse(&sb, sr);
        REAL scx = sr.X + sr.Width / 2.0f, scy = sr.Y + sr.Height / 2.0f;
        Pen wp(Color(255, 255, 255), 2.0f);
        graphics.DrawLine(&wp, scx - 7.0f, scy + 1.0f, scx - 2.0f, scy + 6.0f);
        graphics.DrawLine(&wp, scx - 2.0f, scy + 6.0f, scx + 8.0f, scy - 6.0f);
    }
}

static void FillPanel(Graphics& graphics, const RectF& panel, REAL radius, FrameData* data) {
    GraphicsPath body;
    AddRoundedRectPath(body, panel, radius);
    SolidBrush clientBg(Color(255, 255, 255, 255));
    graphics.FillPath(&clientBg, &body);
    graphics.SetClip(&body);

    INT titleH = ScaleByDpi(kTitleBarHeight, data->dpi);

    // 独立设置窗口: 仅标题栏(最小化/关闭, 无最大化) + 设置内容, 不画设备列表
    if (data->settingsMode) {
        RectF titleRect(0.0f, 0.0f, panel.Width, (REAL)titleH);
        LinearGradientBrush titleBrush(titleRect, kPalette[0], kPalette[kPaletteCount - 1],
            LinearGradientModeHorizontal);
        REAL positions[kPaletteCount];
        for (INT i = 0; i < kPaletteCount; ++i) positions[i] = (REAL)i / (REAL)(kPaletteCount - 1);
        titleBrush.SetInterpolationColors(kPalette, positions, kPaletteCount);
        graphics.FillRectangle(&titleBrush, titleRect);
        Pen highlightPen(Color(255, 255, 255, 120), 1.0f);
        graphics.DrawLine(&highlightPen, 0.0f, (REAL)(titleH - 1), panel.Width, (REAL)(titleH - 1));
        DrawCaptionIcon(graphics, data->btnMin, BtnMin, data->hover, data->dpi);
        DrawCaptionIcon(graphics, data->btnClose, BtnClose, data->hover, data->dpi);
        DrawPanelText(graphics, L"设置", 0.0f, 0.0f, (REAL)data->panelW, (REAL)titleH,
            Color(31, 36, 48), 15, true, true);
        LayoutSettingsWindow(data);
        DrawSettingsWindow(graphics, data);
        graphics.ResetClip();
        return;
    }

    RectF titleRect(0.0f, 0.0f, panel.Width, (REAL)titleH);
    LinearGradientBrush titleBrush(titleRect, kPalette[0], kPalette[kPaletteCount - 1],
        LinearGradientModeHorizontal);
    REAL positions[kPaletteCount];
    for (INT i = 0; i < kPaletteCount; ++i) positions[i] = (REAL)i / (REAL)(kPaletteCount - 1);
    titleBrush.SetInterpolationColors(kPalette, positions, kPaletteCount);
    graphics.FillRectangle(&titleBrush, titleRect);
    Pen highlightPen(Color(255, 255, 255, 120), 1.0f);
    graphics.DrawLine(&highlightPen, 0.0f, (REAL)(titleH - 1), panel.Width, (REAL)(titleH - 1));
    DrawCaptionIcon(graphics, data->btnMin, BtnMin, data->hover, data->dpi);
    DrawCaptionIcon(graphics, data->btnMax, BtnMax, data->hover, data->dpi);
    DrawCaptionIcon(graphics, data->btnClose, BtnClose, data->hover, data->dpi);

    INT dpi = data->dpi;
    INT pad = ScaleByDpi(20, dpi);

    // 工具栏标题与计数
    DrawPanelText(graphics, L"局域网远控设备", (REAL)pad, (REAL)(titleH + ScaleByDpi(14, dpi)),
        200, 24, Color(31, 36, 48), 15, true);
    {
        wchar_t countText[64];
        swprintf_s(countText, 64, L"已发现 %d 台在线", (int)data->devices.size());
        DrawPanelText(graphics, countText, (REAL)pad, (REAL)(titleH + ScaleByDpi(38, dpi)),
            200, 18, Color(139, 146, 163), 12, false);
    }

    // 刷新按钮 (悬停高亮; 未联网时置灰不可按)
    {
        bool disabled = !g_online || data->scanning;
        bool hot = (!disabled && data->hoverCtrl == 1);
        GraphicsPath bp;
        RectF br((REAL)data->btnRefresh.left, (REAL)data->btnRefresh.top,
            (REAL)(data->btnRefresh.right - data->btnRefresh.left),
            (REAL)(data->btnRefresh.bottom - data->btnRefresh.top));
        AddRoundedRectPath(bp, br, 8.0f);
        Color bg = disabled ? Color(243, 245, 248) : (hot ? Color(232, 240, 254) : Color(255, 255, 255));
        SolidBrush btnBg(bg);
        graphics.FillPath(&btnBg, &bp);
        Color pen = disabled ? Color(226, 229, 236) : (hot ? Color(147, 186, 240) : Color(230, 233, 242));
        Pen btnPen(pen, 1.0f);
        graphics.DrawPath(&btnPen, &bp);
        Color txt = disabled ? Color(178, 184, 196) : (hot ? Color(37, 99, 235) : Color(90, 97, 114));
        DrawPanelText(graphics, data->scanning ? L"扫描中…" : L"扫描",
            br.X, br.Y, br.Width, br.Height, txt, 15, false, true);
    }

    // 浏览器设置按钮 (悬停高亮)
    {
        bool hot = (data->hoverCtrl == 2);
        GraphicsPath bp;
        RectF br((REAL)data->btnGear.left, (REAL)data->btnGear.top,
            (REAL)(data->btnGear.right - data->btnGear.left),
            (REAL)(data->btnGear.bottom - data->btnGear.top));
        AddRoundedRectPath(bp, br, 8.0f);
        SolidBrush btnBg(hot ? Color(232, 240, 254) : Color(255, 255, 255));
        graphics.FillPath(&btnBg, &bp);
        Pen btnPen(hot ? Color(147, 186, 240) : Color(230, 233, 242), 1.0f);
        graphics.DrawPath(&btnPen, &bp);
        DrawPanelText(graphics, L"浏览器设置",
            br.X, br.Y, br.Width, br.Height, hot ? Color(37, 99, 235) : Color(90, 97, 114), 15, false, true);
    }

    // 本机联网状态徽标
    {
        GraphicsPath cp;
        RectF cr((REAL)data->netChip.left, (REAL)data->netChip.top,
            (REAL)(data->netChip.right - data->netChip.left),
            (REAL)(data->netChip.bottom - data->netChip.top));
        AddRoundedRectPath(cp, cr, 8.0f);
        SolidBrush chipBg(g_online ? Color(244, 249, 246) : Color(247, 248, 250));
        graphics.FillPath(&chipBg, &cp);
        Pen chipPen(g_online ? Color(220, 239, 228) : Color(229, 232, 238), 1.0f);
        graphics.DrawPath(&chipPen, &cp);
        SolidBrush dotBrush(g_online ? Color(34, 197, 94) : Color(178, 184, 196));
        graphics.FillEllipse(&dotBrush, (REAL)(cr.X + 12), (REAL)(cr.Y + cr.Height / 2 - 4), 8.0f, 8.0f);
        DrawPanelText(graphics, data->netText, cr.X + 28, cr.Y, cr.Width - 34, cr.Height,
            Color(31, 36, 48), 14, false, true);
    }

    // 设备行 (悬停高亮, 叠加滚动偏移并裁剪到可视区, 右侧预留滑块宽度)
    INT gutter = ScaleByDpi(14, dpi);
    for (size_t i = 0; i < data->rows.size() && i < data->devices.size(); ++i) {
        RECT r = data->rows[i];
        r.top -= data->scrollOff;
        r.bottom -= data->scrollOff;
        r.right -= gutter;
        if (r.bottom < data->listTop || r.top > data->listBottom) continue;
        bool active = ((int)i == data->selected);
        bool hot = (data->hoverCtrl == 30 + (int)i);
        GraphicsPath rp;
        RectF rr((REAL)r.left, (REAL)r.top, (REAL)(r.right - r.left), (REAL)(r.bottom - r.top));
        AddRoundedRectPath(rp, rr, 10.0f);
        Color bg = active ? Color(234, 242, 255) : (hot ? Color(232, 240, 254) : Color(255, 255, 255));
        SolidBrush rowBg(bg);
        graphics.FillPath(&rowBg, &rp);
        Color pen = active ? Color(188, 214, 247) : (hot ? Color(147, 186, 240) : Color(230, 233, 242));
        Pen rowPen(pen, 1.0f);
        graphics.DrawPath(&rowPen, &rp);

        SolidBrush od(Color(34, 197, 94));
        graphics.FillEllipse(&od, (REAL)(rr.X + 18), (REAL)(rr.Y + rr.Height / 2 - 5), 10.0f, 10.0f);

        const DeviceInfo& d = data->devices[i];
        DrawPanelText(graphics, d.host, rr.X + 40, rr.Y + 12, rr.Width - 160, 22,
            Color(31, 36, 48), 14, true);
        {
            wchar_t meta[96];
            swprintf_s(meta, 96, L"%s :%d", d.ip.c_str(), d.port);
            DrawPanelText(graphics, meta, rr.X + 40, rr.Y + 36, rr.Width - 160, 18,
                Color(139, 146, 163), 12, false);
        }
        DrawPanelText(graphics, L"打开 →", rr.X + rr.Width - 90, rr.Y, 80, rr.Height,
            Color(139, 146, 163), 12, false, true);
    }

    // 右侧滚动条: 仅当设备内容超出可视区时显示
    {
        INT viewH = data->listBottom - data->listTop;
        INT maxOff = (data->contentH > viewH) ? (data->contentH - viewH) : 0;
        data->trackRect = RECT{ 0,0,0,0 };
        data->thumbRect = RECT{ 0,0,0,0 };
        if (maxOff > 0 && viewH > 0) {
            INT sbW = ScaleByDpi(6, dpi);
            INT sbX = data->panelW - ScaleByDpi(10, dpi) - sbW;
            GraphicsPath trackP;
            RectF trackR((REAL)sbX, (REAL)data->listTop, (REAL)sbW, (REAL)viewH);
            AddRoundedRectPath(trackP, trackR, 3.0f);
            SolidBrush trackBg(Color(238, 241, 249));
            graphics.FillPath(&trackBg, &trackP);
            REAL thumbH = (REAL)viewH * (REAL)viewH / (REAL)data->contentH;
            REAL thumbY = (REAL)data->listTop + (REAL)data->scrollOff * ((REAL)viewH - thumbH) / (REAL)maxOff;
            GraphicsPath thumbP;
            RectF thumbR((REAL)sbX, thumbY, (REAL)sbW, thumbH);
            AddRoundedRectPath(thumbP, thumbR, 3.0f);
            SolidBrush thumbBg(data->thumbDrag ? Color(160, 176, 208) : Color(196, 206, 224));
            graphics.FillPath(&thumbBg, &thumbP);
            // 记录轨道/滑块命中矩形(滑块命中区略放宽便于抓取)
            data->trackRect.left = sbX - ScaleByDpi(6, dpi);
            data->trackRect.top = data->listTop;
            data->trackRect.right = sbX + sbW + ScaleByDpi(6, dpi);
            data->trackRect.bottom = data->listBottom;
            data->thumbRect.left = sbX - ScaleByDpi(6, dpi);
            data->thumbRect.top = (INT)thumbY;
            data->thumbRect.right = sbX + sbW + ScaleByDpi(6, dpi);
            data->thumbRect.bottom = (INT)(thumbY + thumbH);
        }
    }

    // 空状态
    if (data->devices.empty()) {
        const wchar_t* emptyTip = !g_online ? L"当前未联网，无法扫描局域网设备，请先连接网络"
            : data->scanning ? L"正在扫描同 WiFi 设备…"
            : !data->scannedOnce ? L"点击右上角「扫描」按钮，发现局域网内运行的远控设备"
            : L"未发现运行中的远控服务";
        DrawPanelText(graphics, emptyTip,
            (REAL)pad, (REAL)(titleH + ScaleByDpi(120, dpi)),
            (REAL)(data->panelW - 2 * pad), 30, Color(139, 146, 163), 14, false);
    }

    // 状态栏
    INT statusH = ScaleByDpi(34, dpi);
    RectF sb(0.0f, (REAL)(data->panelH - statusH), (REAL)data->panelW, (REAL)statusH);
    SolidBrush sbBg(Color(251, 252, 255));
    graphics.FillRectangle(&sbBg, sb);
    Pen sbPen(Color(238, 241, 249), 1.0f);
    graphics.DrawLine(&sbPen, 0.0f, sb.Y, panel.Width, sb.Y);
    SolidBrush sd(Color(34, 197, 94));
    graphics.FillEllipse(&sd, (REAL)(sb.X + pad), (REAL)(sb.Y + sb.Height / 2 - 4), 8.0f, 8.0f);
    DrawPanelText(graphics, data->statusText, (REAL)(sb.X + pad + 16), sb.Y, 180, sb.Height,
        Color(139, 146, 163), 12, false);
    DrawPanelText(graphics, data->lastScanText, (REAL)(sb.X + sb.Width - ScaleByDpi(220, dpi)), sb.Y,
        (REAL)ScaleByDpi(210, dpi), sb.Height, Color(139, 146, 163), 12, false);

    if (data->settingsOpen) LayoutSettings(data);
    DrawSettingsPanel(graphics, data);

    graphics.ResetClip();
}

static void RenderLayered(HWND hWnd, FrameData* data) {
    RECT rc;
    GetClientRect(hWnd, &rc);
    INT totalW = rc.right - rc.left;
    INT totalH = rc.bottom - rc.top;
    if (totalW <= 0 || totalH <= 0) return;

    INT margin = data->maximized ? 0 : data->margin;
    INT panelW = totalW - 2 * margin;
    INT panelH = totalH - 2 * margin;
    if (panelW > 0 && panelH > 0) {
        data->panelW = panelW;
        data->panelH = panelH;
    }

    HDC screen = GetDC(hWnd);
    BITMAPINFO bmi;
    ZeroMemory(&bmi, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = totalW;
    bmi.bmiHeader.biHeight = -totalH;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = NULL;
    HBITMAP hBmp = CreateDIBSection(screen, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (hBmp == NULL) { ReleaseDC(hWnd, screen); return; }
    HDC memDc = CreateCompatibleDC(screen);
    HBITMAP oldBmp = (HBITMAP)SelectObject(memDc, hBmp);
    if (bits != NULL) ZeroMemory(bits, (SIZE_T)totalW * totalH * 4);

    Graphics graphics(memDc);
    graphics.SetSmoothingMode(SmoothingModeAntiAlias);
    graphics.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    REAL radius = data->isWin11 ? (REAL)ScaleByDpi(kWin11Radius, data->dpi) : 0.0f;
    RectF panel((REAL)margin, (REAL)margin, (REAL)data->panelW, (REAL)data->panelH);
    if (!data->maximized) {
        REAL yOffset = (REAL)ScaleByDpi(3, data->dpi);
        DrawShadow(graphics, panel, radius, margin, yOffset);
    }
    graphics.TranslateTransform(panel.X, panel.Y);
    LayoutBusiness(data);
    RectF panelLocal(0.0f, 0.0f, panel.Width, panel.Height);
    FillPanel(graphics, panelLocal, radius, data);
    graphics.ResetTransform();
    graphics.Flush();

    SIZE sz = { totalW, totalH };
    POINT src = { 0, 0 };
    BLENDFUNCTION blend = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    UpdateLayeredWindow(hWnd, screen, NULL, &sz, memDc, &src, 0, &blend, ULW_ALPHA);

    SelectObject(memDc, oldBmp);
    DeleteObject(hBmp);
    DeleteDC(memDc);
    ReleaseDC(hWnd, screen);
}

// ============================================================================
// 浏览器打开方式配置: 仅本程序使用, 不修改 Windows 系统默认浏览器, 落盘同目录 ini
// ============================================================================
enum BrChoice { BR_SYSTEM = 0, BR_CUSTOM = 1 };

// exe 同目录 BaiqinLanRcWebSvc.ini, 无绝对路径硬编码
static std::wstring GetIniPath(void) {
    wchar_t buf[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(NULL, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"BaiqinLanRcWebSvc.ini";
    std::wstring p(buf);
    size_t slash = p.find_last_of(L"\\/");
    if (slash != std::wstring::npos) p = p.substr(0, slash + 1);
    else p.clear();
    return p + L"BaiqinLanRcWebSvc.ini";
}

static void DetectBrowsers(void) {
    for (size_t i = 0; i < 3; ++i) {
        g_browsers[i].found = false;
        g_browsers[i].exe.clear();
        for (int k = 0; k < 2; ++k) {
            DWORD attr = GetFileAttributesW(g_browsers[i].paths[k]);
            if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                g_browsers[i].found = true;
                g_browsers[i].exe = g_browsers[i].paths[k];
                break;
            }
        }
    }
}

// 仅读取系统 http 关联 ProgId 用于展示, 不写入注册表
static std::wstring ReadSystemDefaultProg(void) {
    HKEY hKey = NULL;
    LONG r = RegOpenKeyExW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice",
        0, KEY_READ, &hKey);
    if (r != ERROR_SUCCESS) return L"(未读取到)";
    wchar_t val[128] = { 0 };
    DWORD size = sizeof(val);
    DWORD type = 0;
    r = RegQueryValueExW(hKey, L"ProgId", NULL, &type, (LPBYTE)val, &size);
    RegCloseKey(hKey);
    if (r != ERROR_SUCCESS || type != REG_SZ) return L"(未读取到)";
    return val;
}

static void LoadBrowserConfig(void) {
    std::wstring ini = GetIniPath();
    wchar_t buf[512] = { 0 };
    GetPrivateProfileStringW(L"Browser", L"Choice", L"System", buf, 512, ini.c_str());
    std::wstring c(buf);
    // 旧版 ini 里的 Edge/Chrome/Firefox 选项已移除, 一律回落到跟随系统
    if (c == L"Custom") g_cfg.choice = BR_CUSTOM;
    else g_cfg.choice = BR_SYSTEM;
    GetPrivateProfileStringW(L"Browser", L"CustomPath", L"", buf, 512, ini.c_str());
    g_cfg.custom = buf;
}

static void SaveBrowserConfig(void) {
    std::wstring ini = GetIniPath();
    const wchar_t* key = L"System";
    if (g_cfg.choice == BR_CUSTOM) key = L"Custom";
    WritePrivateProfileStringW(L"Browser", L"Choice", key, ini.c_str());
    WritePrivateProfileStringW(L"Browser", L"CustomPath", g_cfg.custom.c_str(), ini.c_str());
}

// [Adapter] Choice=Auto|Manual, Guid=选定网卡 GUID
static void LoadAdapterConfig(void) {
    std::wstring ini = GetIniPath();
    wchar_t buf[1024] = { 0 };
    GetPrivateProfileStringW(L"Adapter", L"Choice", L"Auto", buf, 1024, ini.c_str());
    g_adp.mode = (std::wstring(buf) == L"Manual") ? 1 : 0;
    GetPrivateProfileStringW(L"Adapter", L"Guid", L"", buf, 1024, ini.c_str());
    g_adp.guid = buf;
}

static void SaveAdapterConfig(void) {
    std::wstring ini = GetIniPath();
    WritePrivateProfileStringW(L"Adapter", L"Choice", g_adp.mode == 1 ? L"Manual" : L"Auto", ini.c_str());
    WritePrivateProfileStringW(L"Adapter", L"Guid", g_adp.guid.c_str(), ini.c_str());
}

// 按完整可执行路径回退外部浏览器(默认关联可能被内置容器静默接管)
static bool RunExternalBrowser(const std::wstring& url) {
    for (size_t i = 0; i < 3; ++i) {
        if (!g_browsers[i].found) continue;
        HINSTANCE h = ShellExecuteW(NULL, L"open", g_browsers[i].exe.c_str(), url.c_str(), NULL, SW_SHOWNORMAL);
        if ((INT_PTR)h > 32) return true;
    }
    return false;
}

// 打开设备对应的网页: 按 ini 选择启动, 缺失时回退系统默认, 再回退已检测到的浏览器
static void OpenDeviceUrl(const DeviceInfo& d) {
    std::wstring url = L"http://" + d.ip + L":" + std::to_wstring(d.port) + L"/";
    const wchar_t* exe = NULL;
    if (g_cfg.choice == BR_CUSTOM) exe = !g_cfg.custom.empty() ? g_cfg.custom.c_str() : NULL;
    if (exe != NULL) {
        DWORD attr = GetFileAttributesW(exe);
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            HINSTANCE h = ShellExecuteW(NULL, L"open", exe, url.c_str(), NULL, SW_SHOWNORMAL);
            if ((INT_PTR)h > 32) return;
        }
    }
    HINSTANCE h = ShellExecuteW(NULL, L"open", url.c_str(), NULL, NULL, SW_SHOWNORMAL);
    if ((INT_PTR)h > 32) return;
    RunExternalBrowser(url);
}

// 打开独立设置窗口(已打开则前置), 主窗口齿轮按钮调用
static void OpenSettingsWindow(void) {
    if (g_hwndSettings && IsWindow(g_hwndSettings)) {
        ShowWindow(g_hwndSettings, SW_RESTORE);
        SetForegroundWindow(g_hwndSettings);
        return;
    }
    HINSTANCE hInst = GetModuleHandleW(NULL);
    g_hwndSettings = BaiqinCreateFrameWindow(hInst, 460, 660, SW_SHOW, true);
}

static LRESULT CALLBACK FrameWndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam) {
    FrameData* data = (FrameData*)GetWindowLongPtrW(hWnd, GWLP_USERDATA);

    switch (message) {
    case WM_CREATE: {
        FrameData* self = new FrameData();
        self->hWnd = hWnd;
        self->dpi = (INT)GetDpiForWindow(hWnd);
        self->maximized = false;
        self->isWin11 = (GetSystemBuildNumber() >= 22000);
        self->hover = BtnNone;
        self->margin = ScaleByDpi(kShadowMargin, self->dpi);
        self->panelW = 0;
        self->panelH = 0;
        self->selected = -1;
        self->scanning = false;
        self->scannedOnce = false;
        self->scrollOff = 0;
        self->listTop = 0;
        self->listBottom = 0;
        self->contentH = 0;
        self->thumbDrag = false;
        self->dragGrabDy = 0;
        self->adpScroll = 0;
        self->adpScrollMax = 0;
        self->adpDrag = false;
        self->adpGrabDy = 0;
        self->thumbRect = RECT{ 0,0,0,0 };
        self->trackRect = RECT{ 0,0,0,0 };
        self->statusText = L"点击「扫描」发现局域网设备";
        self->settingsOpen = false;
        // WM_CREATE 的 lParam 指向 CREATESTRUCT, 设置模式标志在 lpCreateParams 中
        LPCREATESTRUCT pcs = (LPCREATESTRUCT)lParam;
        self->settingsMode = (pcs != NULL && pcs->lpCreateParams != NULL);
        self->hoverCtrl = 0;
        self->selChoice = g_cfg.choice;
        self->editCustom = g_cfg.custom;
        self->selAdpMode = g_adp.mode;
        self->selAdpSel.clear();
        if (self->settingsMode) {
            CollectAdapters(self->adapters);
            std::vector<std::wstring> saved = ParseAdpGuids(g_adp.guid);
            for (int i = 0; i < (int)self->adapters.size(); ++i)
                for (const auto& sg : saved)
                    if (self->adapters[i].guid == sg) { self->selAdpSel.push_back(i); break; }
        }
        SetWindowLongPtrW(hWnd, GWLP_USERDATA, (LONG_PTR)self);

        RECT rc;
        GetClientRect(hWnd, &rc);
        LayoutCaptionButtons(self, rc.right - rc.left - 2 * self->margin);
        // 命令行 --settings 时需要主动触发首次渲染以显示面板
        if (g_openSettingsOnStart) RenderLayered(hWnd, self);
        return 0;
    }

    case WM_DPICHANGED: {
        if (data != NULL) {
            data->dpi = (INT)LOWORD(wParam);
            data->margin = ScaleByDpi(kShadowMargin, data->dpi);
            RECT rc;
            GetClientRect(hWnd, &rc);
            LayoutCaptionButtons(data, (rc.right - rc.left) - 2 * data->margin);
            RenderLayered(hWnd, data);
        }
        return 0;
    }

    case WM_SIZE: {
        if (data != NULL) {
            data->maximized = (wParam == SIZE_MAXIMIZED);
            RECT rc;
            GetClientRect(hWnd, &rc);
            INT m = data->maximized ? 0 : data->margin;
            LayoutCaptionButtons(data, (rc.right - rc.left) - 2 * m);
            RenderLayered(hWnd, data);
        }
        return 0;
    }

    case WM_GETMINMAXINFO: {
        if (data != NULL) {
            PMINMAXINFO mmi = (PMINMAXINFO)lParam;
            INT minW = ScaleByDpi(kMinPanelW, data->dpi) + 2 * data->margin;
            INT minH = ScaleByDpi(kMinPanelH, data->dpi) + 2 * data->margin;
            mmi->ptMinTrackSize.x = minW;
            mmi->ptMinTrackSize.y = minH;
        }
        return 0;
    }

    case WM_NCCALCSIZE: return 0;

    case WM_NCHITTEST: {
        if (data == NULL) break;
        POINT pt;
        pt.x = GET_X_LPARAM(lParam);
        pt.y = GET_Y_LPARAM(lParam);
        ScreenToClient(hWnd, &pt);
        INT margin = data->maximized ? 0 : data->margin;
        pt.x -= margin;
        pt.y -= margin;
        if (pt.x < 0 || pt.y < 0 || pt.x >= data->panelW || pt.y >= data->panelH) return HTTRANSPARENT;

        INT thickness = ScaleByDpi(kResizeBorder, data->dpi);
        if (!data->maximized) {
            if (pt.x < thickness && pt.y < thickness) return HTTOPLEFT;
            if (pt.x > data->panelW - thickness && pt.y < thickness) return HTTOPRIGHT;
            if (pt.x < thickness && pt.y > data->panelH - thickness) return HTBOTTOMLEFT;
            if (pt.x > data->panelW - thickness && pt.y > data->panelH - thickness) return HTBOTTOMRIGHT;
            if (pt.x < thickness) return HTLEFT;
            if (pt.x > data->panelW - thickness) return HTRIGHT;
            if (pt.y < thickness) return HTTOP;
            if (pt.y > data->panelH - thickness) return HTBOTTOM;
        }
        INT titleH = ScaleByDpi(kTitleBarHeight, data->dpi);
        if (pt.y < titleH) {
            if (HitTestButton(data, pt.x, pt.y) != BtnNone) return HTCLIENT;
            return HTCAPTION;
        }
        return HTCLIENT;
    }

    case WM_MOUSEMOVE: {
        if (data == NULL) break;
        INT margin = data->maximized ? 0 : data->margin;
        INT x = GET_X_LPARAM(lParam) - margin;
        INT y = GET_Y_LPARAM(lParam) - margin;

        // 拖拽滑块: 把鼠标纵向位移映射为滚动偏移
        if (data->thumbDrag) {
            INT viewH = data->listBottom - data->listTop;
            INT maxOff = (data->contentH > viewH) ? (data->contentH - viewH) : 0;
            REAL thumbH = (REAL)viewH * (REAL)viewH / (REAL)data->contentH;
            REAL trackSpan = (REAL)viewH - thumbH;
            REAL newThumbTop = (REAL)y - data->dragGrabDy;
            INT newOff = (trackSpan > 0.0f) ? (INT)((newThumbTop - data->listTop) * maxOff / trackSpan) : 0;
            if (newOff < 0) newOff = 0;
            if (newOff > maxOff) newOff = maxOff;
            data->scrollOff = newOff;
            data->hoverCtrl = 0;
            RenderLayered(hWnd, data);
            return 0;
        }

        // 设置窗口网卡清单滑块拖拽
        if (data->adpDrag) {
            INT viewH = data->adpView.bottom - data->adpView.top;
            INT maxOff = data->adpScrollMax;
            INT contentH = viewH + maxOff;
            REAL thumbH = (REAL)viewH * (REAL)viewH / (REAL)contentH;
            REAL trackSpan = (REAL)viewH - thumbH;
            REAL newThumbTop = (REAL)y - data->adpGrabDy;
            INT newOff = (trackSpan > 0.0f) ? (INT)((newThumbTop - data->adpView.top) * maxOff / trackSpan) : 0;
            if (newOff < 0) newOff = 0;
            if (newOff > maxOff) newOff = maxOff;
            data->adpScroll = newOff;
            data->hoverCtrl = 0;
            RenderLayered(hWnd, data);
            return 0;
        }

        CaptionButton oldHit = data->hover;
        CaptionButton hit = HitTestButton(data, x, y);
        data->hover = hit;

        POINT p = { x, y };
        int hover = 0;
        if (data->settingsMode) {
            for (int i = 0; i < 2; ++i) if (PtInRect(&data->optRows[i], p)) hover = 10 + i;
            if (hover == 0 && PtInRect(&data->customBox, p)) hover = 20;
            if (hover == 0 && PtInRect(&data->btnBrowse, p)) hover = 21;
            for (int i = 0; i < 2; ++i) if (PtInRect(&data->adpOptRows[i], p)) hover = 40 + i;
            if (hover == 0 && data->selAdpMode == 1) {
                for (int i = 0; i < (int)data->adapters.size() && i < 16; ++i)
                    if (PtInRect(&data->adpRows[i], p)) { hover = 50 + i; break; }
            }
            if (hover == 0 && PtInRect(&data->btnAdpRefresh, p)) hover = 42;
            if (hover == 0 && PtInRect(&data->btnRestore, p)) hover = 22;
            if (hover == 0 && PtInRect(&data->btnSave, p)) hover = 23;
            if (hover == 0 && PtInRect(&data->btnCancel, p)) hover = 24;
        }
        else if (data->settingsOpen) {
            for (int i = 0; i < 2; ++i) if (PtInRect(&data->optRows[i], p)) hover = 10 + i;
            if (hover == 0 && PtInRect(&data->customBox, p)) hover = 20;
            if (hover == 0 && PtInRect(&data->btnBrowse, p)) hover = 21;
            if (hover == 0 && PtInRect(&data->btnRestore, p)) hover = 22;
            if (hover == 0 && PtInRect(&data->btnSave, p)) hover = 23;
            if (hover == 0 && PtInRect(&data->btnCancel, p)) hover = 24;
        }
        else {
            if (g_online && !data->scanning && PtInRect(&data->btnRefresh, p)) hover = 1;
            else if (PtInRect(&data->btnGear, p)) hover = 2;
            else {
                for (size_t i = 0; i < data->rows.size(); ++i) {
                    RECT rr = data->rows[i];
                    rr.top -= data->scrollOff;
                    rr.bottom -= data->scrollOff;
                    if (PtInRect(&rr, p)) { hover = 30 + (int)i; break; }
                }
            }
        }
        // 悬停在普通按钮/可点控件上显示手型光标; 标题栏最小化/最大化/关闭保持箭头不变
        BOOL clickable = (hover != 0);
        SetCursor(LoadCursorW(NULL, clickable ? MAKEINTRESOURCEW(32649) : MAKEINTRESOURCEW(32512)));

        if (hover != data->hoverCtrl || hit != oldHit) {
            data->hoverCtrl = hover;
            RenderLayered(hWnd, data);
        }

        TRACKMOUSEEVENT track;
        track.cbSize = sizeof(TRACKMOUSEEVENT);
        track.dwFlags = TME_LEAVE;
        track.hwndTrack = hWnd;
        TrackMouseEvent(&track);
        return 0;
    }

    case WM_MOUSELEAVE: {
        if (data != NULL && (data->hover != BtnNone || data->hoverCtrl != 0)) {
            data->hover = BtnNone;
            data->hoverCtrl = 0;
            RenderLayered(hWnd, data);
        }
        return 0;
    }

    case WM_LBUTTONDOWN: {
        if (data == NULL) break;
        INT margin = data->maximized ? 0 : data->margin;
        POINT pt;
        pt.x = GET_X_LPARAM(lParam) - margin;
        pt.y = GET_Y_LPARAM(lParam) - margin;

        CaptionButton hit = HitTestButton(data, pt.x, pt.y);
        if (hit != BtnNone) {
            switch (hit) {
            case BtnClose:  PostMessageW(hWnd, WM_CLOSE, 0, 0); return 0;
            case BtnMin:    ShowWindow(hWnd, SW_MINIMIZE); return 0;
            case BtnMax:    ShowWindow(hWnd, data->maximized ? SW_RESTORE : SW_MAXIMIZE); return 0;
            default: break;
            }
        }

        // 独立设置窗口: 处理浏览器/网卡控件
        if (data->settingsMode) {
            for (int i = 0; i < 2; ++i)
                if (PtInRect(&data->optRows[i], pt)) { data->selChoice = i; RenderLayered(hWnd, data); return 0; }
            if (PtInRect(&data->btnBrowse, pt)) {
                wchar_t file[MAX_PATH] = { 0 };
                OPENFILENAMEW ofn;
                ZeroMemory(&ofn, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hWnd;
                ofn.lpstrFilter = L"可执行文件\0*.exe\0所有文件\0*.*\0";
                ofn.lpstrFile = file;
                ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                if (GetOpenFileNameW(&ofn)) data->editCustom = file;
                RenderLayered(hWnd, data);
                return 0;
            }
            for (int i = 0; i < 2; ++i)
                if (PtInRect(&data->adpOptRows[i], pt)) { data->selAdpMode = i; RenderLayered(hWnd, data); return 0; }
            // 按下右侧滑块: 进入拖拽并捕获鼠标
            if (data->adpScrollMax > 0 && PtInRect(&data->adpThumb, pt)) {
                data->adpDrag = true;
                data->adpGrabDy = pt.y - data->adpThumb.top;
                SetCapture(hWnd);
                RenderLayered(hWnd, data);
                return 0;
            }
            if (data->selAdpMode == 1 && PtInRect(&data->adpView, pt)) {
                for (int i = 0; i < (int)data->adapters.size() && i < 16; ++i)
                    if (PtInRect(&data->adpRows[i], pt)) {
                        // 点一下勾选, 再点一下取消(多选切换), 所有网卡行均可点
                        bool found = false;
                        for (size_t k = 0; k < data->selAdpSel.size(); ++k)
                            if (data->selAdpSel[k] == i) { data->selAdpSel.erase(data->selAdpSel.begin() + k); found = true; break; }
                        if (!found) data->selAdpSel.push_back(i);
                        RenderLayered(hWnd, data); return 0;
                    }
            }
            if (PtInRect(&data->btnAdpRefresh, pt)) {
                CollectAdapters(data->adapters);
                data->selAdpSel.clear();
                data->adpScroll = 0;
                std::vector<std::wstring> saved = ParseAdpGuids(g_adp.guid);
                for (int i = 0; i < (int)data->adapters.size(); ++i)
                    for (const auto& sg : saved)
                        if (data->adapters[i].guid == sg) { data->selAdpSel.push_back(i); break; }
                RenderLayered(hWnd, data);
                return 0;
            }
            if (PtInRect(&data->btnRestore, pt)) {
                data->selChoice = 0;
                data->editCustom.clear();
                data->selAdpMode = 0;
                data->selAdpSel.clear();
                data->adpScroll = 0;
                RenderLayered(hWnd, data);
                return 0;
            }
            if (PtInRect(&data->btnCancel, pt)) { PostMessageW(hWnd, WM_CLOSE, 0, 0); return 0; }
            if (PtInRect(&data->btnSave, pt)) {
                g_cfg.choice = data->selChoice;
                g_cfg.custom = data->editCustom;
                g_adp.mode = data->selAdpMode;
                g_adp.guid.clear();
                if (g_adp.mode == 1) {
                    // 多选: 以分号连接所有勾选网卡的 GUID, 空选择即清空
                    for (size_t k = 0; k < data->selAdpSel.size(); ++k) {
                        int idx = data->selAdpSel[k];
                        if (idx >= 0 && idx < (int)data->adapters.size()) {
                            if (!g_adp.guid.empty()) g_adp.guid += L";";
                            g_adp.guid += data->adapters[idx].guid;
                        }
                    }
                }
                SaveBrowserConfig();
                SaveAdapterConfig();
                PostMessageW(hWnd, WM_CLOSE, 0, 0);
                return 0;
            }
            return 0;
        }

        // 设置浮层打开时, 优先处理面板内控件
        if (data->settingsOpen) {
            for (int i = 0; i < 2; ++i) {
                if (PtInRect(&data->optRows[i], pt)) {
                    data->selChoice = i;
                    RenderLayered(hWnd, data);
                    return 0;
                }
            }
            if (PtInRect(&data->btnSave, pt)) {
                g_cfg.choice = data->selChoice;
                g_cfg.custom = data->editCustom;
                SaveBrowserConfig();
                data->settingsOpen = false;
                RenderLayered(hWnd, data);
                return 0;
            }
            if (PtInRect(&data->btnRestore, pt)) {
                data->selChoice = 0;
                data->editCustom.clear();
                RenderLayered(hWnd, data);
                return 0;
            }
            if (PtInRect(&data->btnCancel, pt)) {
                // 取消: 放弃未保存编辑, 恢复为已保存配置并关闭面板
                data->selChoice = g_cfg.choice;
                data->editCustom = g_cfg.custom;
                data->settingsOpen = false;
                RenderLayered(hWnd, data);
                return 0;
            }
            if (PtInRect(&data->btnBrowse, pt)) {
                wchar_t file[MAX_PATH] = { 0 };
                OPENFILENAMEW ofn;
                ZeroMemory(&ofn, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hWnd;
                ofn.lpstrFilter = L"可执行文件\0*.exe\0所有文件\0*.*\0";
                ofn.lpstrFile = file;
                ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                if (GetOpenFileNameW(&ofn)) data->editCustom = file;
                RenderLayered(hWnd, data);
                return 0;
            }
            return 0; // 面板打开时点击空白不穿透到列表
        }

        if (PtInRect(&data->btnGear, pt)) {
            OpenSettingsWindow();
            return 0;
        }

        // 按下滑块: 进入拖拽并捕获鼠标
        if (!data->settingsOpen && data->thumbRect.right > data->thumbRect.left && PtInRect(&data->thumbRect, pt)) {
            data->thumbDrag = true;
            data->dragGrabDy = pt.y - data->thumbRect.top;
            SetCapture(hWnd);
            RenderLayered(hWnd, data);
            return 0;
        }
        if (g_online && !data->scanning && PtInRect(&data->btnRefresh, pt)) {
            // 再次点击: 清空旧设备列表与状态, 从零重新扫描
            data->devices.clear();
            data->selected = -1;
            data->scrollOff = 0;
            data->lastScanText.clear();
            data->statusText = L"扫描中…";
            RenderLayered(hWnd, data);
            ScanDevicesAsync(hWnd);
            return 0;
        }
        for (size_t i = 0; i < data->rows.size(); ++i) {
            RECT rr = data->rows[i];
            rr.top -= data->scrollOff;
            rr.bottom -= data->scrollOff;
            if (PtInRect(&rr, pt)) {
                data->selected = (int)i;
                RenderLayered(hWnd, data);
                if (i < data->devices.size()) OpenDeviceUrl(data->devices[i]);
                return 0;
            }
        }
        break;
    }

    case WM_LBUTTONDBLCLK: {
        if (data == NULL) break;
        INT margin = data->maximized ? 0 : data->margin;
        POINT pt;
        pt.x = GET_X_LPARAM(lParam) - margin;
        pt.y = GET_Y_LPARAM(lParam) - margin;
        for (size_t i = 0; i < data->rows.size() && i < data->devices.size(); ++i) {
            RECT rr = data->rows[i];
            rr.top -= data->scrollOff;
            rr.bottom -= data->scrollOff;
            if (PtInRect(&rr, pt)) {
                OpenDeviceUrl(data->devices[i]);
                return 0;
            }
        }
        break;
    }

    case WM_MOUSEWHEEL: {
        if (data == NULL) break;
        // 独立设置窗口: 网卡清单滚轮滚动
        if (data->settingsMode && data->adpScrollMax > 0) {
            INT delta = GET_WHEEL_DELTA_WPARAM(wParam);
            INT step = ScaleByDpi(80, data->dpi);
            data->adpScroll += (delta > 0) ? -step : step;
            if (data->adpScroll < 0) data->adpScroll = 0;
            if (data->adpScroll > data->adpScrollMax) data->adpScroll = data->adpScrollMax;
            data->hoverCtrl = 0;
            RenderLayered(hWnd, data);
            return 0;
        }
        if (data->settingsOpen) break;   // 设置面板打开时不滚动列表
        INT viewH = data->listBottom - data->listTop;
        INT maxOff = (data->contentH > viewH) ? (data->contentH - viewH) : 0;
        if (maxOff <= 0) break;
        INT delta = GET_WHEEL_DELTA_WPARAM(wParam);
        INT step = ScaleByDpi(80, data->dpi);   // 每格滚动量
        data->scrollOff += (delta > 0) ? -step : step;
        if (data->scrollOff < 0) data->scrollOff = 0;
        if (data->scrollOff > maxOff) data->scrollOff = maxOff;
        data->hoverCtrl = 0;
        RenderLayered(hWnd, data);
        return 0;
    }

    case WM_LBUTTONUP: {
        if (data != NULL && data->adpDrag) {
            data->adpDrag = false;
            ReleaseCapture();
            RenderLayered(hWnd, data);
            return 0;
        }
        if (data != NULL && data->thumbDrag) {
            data->thumbDrag = false;
            ReleaseCapture();
            RenderLayered(hWnd, data);
            return 0;
        }
        break;
    }

    case WM_USER_DEVICES: {
        auto* list = (std::vector<DeviceInfo>*)lParam;
        if (data != NULL && list != NULL) {
            data->devices = *list;
            data->selected = -1;
            data->scrollOff = 0;
            data->scannedOnce = true;
            data->statusText = L"扫描完成";
            SYSTEMTIME st;
            GetLocalTime(&st);
            wchar_t t[32];
            swprintf_s(t, 32, L"上次扫描 %02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
            data->lastScanText = t;
            RenderLayered(hWnd, data);
        }
        delete list;
        return 0;
    }

    case WM_USER_NET: {
        auto* text = (std::wstring*)lParam;
        if (data != NULL && text != NULL) {
            data->netText = *text;
            g_online = (text->find(L"未联网") == std::wstring::npos);
            RenderLayered(hWnd, data);
        }
        delete text;
        return 0;
    }

    case WM_USER_SCANNING: {
        if (data != NULL) {
            data->scanning = (wParam == 1);
            if (data->scanning) data->statusText = L"扫描中…";
            RenderLayered(hWnd, data);
        }
        return 0;
    }

    case WM_TIMER: {
        std::wstring* s = new std::wstring(DetectNetStatus());
        PostMessageW(hWnd, WM_USER_NET, 0, (LPARAM)s);
        return 0;
    }

                 // 应用重新激活/回到前台时立即复检一次, 兜底补可能漏掉的变化
    case WM_ACTIVATEAPP: {
        if (wParam != 0) {
            std::wstring* s = new std::wstring(DetectNetStatus());
            PostMessageW(hWnd, WM_USER_NET, 0, (LPARAM)s);
        }
        return 0;
    }

    case WM_PAINT: {
        if (data != NULL) {
            PAINTSTRUCT ps;
            BeginPaint(hWnd, &ps);
            RenderLayered(hWnd, data);
            EndPaint(hWnd, &ps);
        }
        return 0;
    }

    case WM_ERASEBKGND: return 1;

    case WM_DESTROY: {
        if (data != NULL && data->settingsMode) {
            if (g_hwndSettings == hWnd) g_hwndSettings = NULL;
            return 0;   // 设置窗口关闭不退出主消息循环
        }
        InterlockedExchange(&g_netWatchStop, 1);
        PostQuitMessage(0);
        return 0;
    }

    case WM_NCDESTROY: {
        FrameData* self = (FrameData*)GetWindowLongPtrW(hWnd, GWLP_USERDATA);
        delete self;
        SetWindowLongPtrW(hWnd, GWLP_USERDATA, (LONG_PTR)nullptr);
        return 0;
    }

    default: break;
    }
    return DefWindowProcW(hWnd, message, wParam, lParam);
}

static BOOL BaiqinRegisterFrameClass(HINSTANCE hInstance) {
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = 0;
    wc.lpfnWndProc = FrameWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    // 仅用于任务栏/任务管理器图标显示; 自定义标题栏内部不绘制该图标, 左上角保持空白
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hbrBackground = NULL;
    wc.lpszClassName = kFrameClassName;
    return RegisterClassExW(&wc) != 0;
}

static HWND BaiqinCreateFrameWindow(HINSTANCE hInstance, INT width, INT height, int nCmdShow, bool settingsMode = false) {
    INT dpi = GetDpiForSystem();
    INT margin = ScaleByDpi(kShadowMargin, dpi);
    INT winW = width + 2 * margin;
    INT winH = height + 2 * margin;

    RECT rcWork;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &rcWork, 0);
    INT workW = rcWork.right - rcWork.left;
    INT workH = rcWork.bottom - rcWork.top;
    if (winW > workW) winW = workW;   // 小屏/低分辨率电脑不超出工作区
    if (winH > workH) winH = workH;
    INT x = rcWork.left + (workW - winW) / 2;
    INT y = rcWork.top + (workH - winH) / 2;
    if (x < rcWork.left) x = rcWork.left;
    if (y < rcWork.top) y = rcWork.top;

    DWORD style = settingsMode ? (WS_POPUP | WS_MINIMIZEBOX)
        : (WS_POPUP | WS_MINIMIZEBOX | WS_MAXIMIZEBOX);
    HWND hWnd = CreateWindowExW(
        WS_EX_LAYERED, kFrameClassName, L"局域网远控设备客户端",
        style,
        x, y, winW, winH, nullptr, nullptr, hInstance, settingsMode ? (LPVOID)1 : (LPVOID)0);
    if (hWnd != NULL) {
        SetWindowPos(hWnd, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_HIDEWINDOW);
        ShowWindow(hWnd, nCmdShow);
        UpdateWindow(hWnd);
    }
    return hWnd;
}

// ============================================================================
// 四、程序入口
// ============================================================================
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    if (lpCmdLine) {
        std::string cmd(lpCmdLine);
        if (cmd.find("--settings") != std::string::npos ||
            cmd.find("/settings") != std::string::npos ||
            cmd.find("-settings") != std::string::npos) {
            g_openSettingsOnStart = true;
        }
    }

    EnableDpiAwareness();

    DetectBrowsers();
    LoadBrowserConfig();
    LoadAdapterConfig();
    g_sysDefaultProg = ReadSystemDefaultProg();

    ULONG_PTR gdiToken = 0;
    GdiplusStartupInput gdiInput;
    GdiplusStartup(&gdiToken, &gdiInput, nullptr);

    if (!BaiqinRegisterFrameClass(hInstance)) {
        GdiplusShutdown(gdiToken);
        return 0;
    }

    HWND hWnd = BaiqinCreateFrameWindow(hInstance, 860, 560, nCmdShow);
    if (hWnd == NULL) {
        GdiplusShutdown(gdiToken);
        return 0;
    }

    // 初始本机联网状态
    {
        std::wstring* s = new std::wstring(DetectNetStatus());
        SendMessageW(hWnd, WM_USER_NET, 0, (LPARAM)s);
    }
    // 启动网络变化监听线程(地址/路由变化即时刷新)
    CreateThread(NULL, 0, NetWatchThread, hWnd, 0, NULL);
    // 2 秒周期兜底轮询(实时感知插线/拔线/WiFi 切换)
    SetTimer(hWnd, 1, 2000, NULL);
    // 命令行 --settings: 启动即弹出独立设置窗口
    if (g_openSettingsOnStart) OpenSettingsWindow();
    // 首次启动不自动扫描, 由用户点击「扫描」按钮后才发起探测

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    KillTimer(hWnd, 1);
    GdiplusShutdown(gdiToken);
    return (int)msg.wParam;
}
