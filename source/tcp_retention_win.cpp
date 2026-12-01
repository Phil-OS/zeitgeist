#include <winsock2.h>
#include "win_support.hpp"
#include "tcp_retention_win.hpp"

#include <fwpmu.h>
#include <iphlpapi.h>

#include <cstring>
#include <memory>

namespace zeitgeist {
namespace {
// Windows SDK identifiers. Some MinGW versions omit the GUID definitions.
constexpr GUID receive_accept{0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}};
constexpr GUID local_address{0xd9ee00de, 0xc1ef, 0x4617, {0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}};
constexpr GUID remote_address{0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};
constexpr GUID protocol{0x3971ef2b, 0x623e, 0x4f9a, {0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}};
constexpr GUID local_port{0x0c1ba1af, 0x5765, 0x453f, {0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}};
constexpr GUID remote_port{0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
constexpr GUID flags{0x632ce23b, 0x5167, 0x435c, {0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}};
constexpr UINT32 persistent_sublayer = 0x00000001; // FWPM_SUBLAYER_FLAG_PERSISTENT
constexpr UINT32 persistent_filter = 0x00000001;   // FWPM_FILTER_FLAG_PERSISTENT
constexpr std::int64_t filetime_epoch = 116'444'736'000'000'000LL;

// Throw a Windows error when a Windows Filtering Platform call fails.
void check_wfp(DWORD result, const char* operation) {
    if (result != ERROR_SUCCESS) throw windows_error(operation, result);
}

class WfpTransaction {
public:
    // Open the filtering engine and begin a transaction for a guard update.
    WfpTransaction() {
        FWPM_SESSION0 session{};
        session.txnWaitTimeoutInMSec = 1000;
        check_wfp(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "Open WFP engine");
        const auto result = FwpmTransactionBegin0(engine, 0);
        if (result != ERROR_SUCCESS) {
            FwpmEngineClose0(engine);
            throw windows_error("Open WFP transaction", result);
        }
    }
    // Close the engine session and discard any uncommitted changes.
    ~WfpTransaction() { FwpmEngineClose0(engine); }
    // Apply the filter and sublayer changes atomically.
    void commit() { check_wfp(FwpmTransactionCommit0(engine), "Commit TCP guard transaction"); }
    HANDLE engine = nullptr;
};

// Use the retained flow ID bytes as the filter and sublayer GUID.
GUID guard_key(const GrantId& id) {
    GUID result{};
    static_assert(sizeof(result) == sizeof(id));
    std::memcpy(&result, id.data(), id.size());
    return result;
}

// Convert the IPv4 octets to the host-order integer expected by WFP.
DWORD host_address(const Ipv4& bytes) {
    return (static_cast<DWORD>(bytes[0]) << 24) | (static_cast<DWORD>(bytes[1]) << 16) |
           (static_cast<DWORD>(bytes[2]) << 8) | bytes[3];
}

// Copy a TCP table address in network byte order into IPv4 octets.
Ipv4 network_address(DWORD value) {
    Ipv4 bytes{};
    std::memcpy(bytes.data(), &value, bytes.size());
    return bytes;
}

// Free data allocated by the filtering engine.
void free_wfp(void* item) { FwpmFreeMemory0(&item); }
}

// Collect established IPv4 flows with creation times in 100 ns units since the Unix epoch.
std::vector<TcpFlow> ipv4_established_tcp() {
    DWORD bytes = 0;
    DWORD result = GetExtendedTcpTable(nullptr, &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_CONNECTIONS, 0);
    std::vector<std::uint64_t> buffer;
    for (int retry = 0; result == ERROR_INSUFFICIENT_BUFFER && retry < 4; ++retry) {
        buffer.resize((static_cast<std::size_t>(bytes) + sizeof(buffer[0]) - 1) / sizeof(buffer[0]));
        result = GetExtendedTcpTable(buffer.data(), &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_CONNECTIONS, 0);
    }
    if (result != NO_ERROR) throw windows_error("Enumerate IPv4 TCP connections", result);
    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_MODULE*>(buffer.data());
    std::vector<TcpFlow> flows;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB || row.liCreateTimestamp.QuadPart <= filetime_epoch) continue;
        flows.push_back({{network_address(row.dwLocalAddr), network_address(row.dwRemoteAddr)},
                         ntohs(static_cast<u_short>(row.dwLocalPort)), ntohs(static_cast<u_short>(row.dwRemotePort)),
                         row.liCreateTimestamp.QuadPart - filetime_epoch});
    }
    return flows;
}

// Persist a WFP filter and sublayer that block initial authorization for the matching flow.
void add_tcp_guard(const RetainedTcp& connection, const std::wstring& name) {
    WfpTransaction transaction;
    const auto key = guard_key(connection.id);
    std::wstring display(name);
    FWPM_SUBLAYER0 sublayer{};
    sublayer.subLayerKey = key;
    sublayer.displayData.name = display.data();
    sublayer.flags = persistent_sublayer;
    check_wfp(FwpmSubLayerAdd0(transaction.engine, &sublayer, nullptr), "Add TCP guard sublayer");

    const auto& flow = connection.flow;
    std::array<FWPM_FILTER_CONDITION0, 6> matches{};
    const std::array<GUID, 6> fields{local_address, remote_address, protocol, local_port, remote_port, flags};
    for (std::size_t i = 0; i < matches.size(); ++i) {
        matches[i].fieldKey = fields[i];
        matches[i].matchType = FWP_MATCH_EQUAL;
    }
    matches[0].conditionValue.type = FWP_UINT32;
    matches[0].conditionValue.uint32 = host_address(flow.peer.local);
    matches[1].conditionValue.type = FWP_UINT32;
    matches[1].conditionValue.uint32 = host_address(flow.peer.remote);
    matches[2].conditionValue.type = FWP_UINT8;
    matches[2].conditionValue.uint8 = IPPROTO_TCP;
    matches[3].conditionValue.type = FWP_UINT16;
    matches[3].conditionValue.uint16 = flow.local_port;
    matches[4].conditionValue.type = FWP_UINT16;
    matches[4].conditionValue.uint16 = flow.remote_port;
    matches[5].conditionValue.type = FWP_UINT32;
    matches[5].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE;
    matches[5].matchType = FWP_MATCH_FLAGS_NONE_SET;

    FWPM_FILTER0 filter{};
    filter.filterKey = key;
    filter.layerKey = receive_accept;
    filter.subLayerKey = key;
    filter.displayData.name = display.data();
    filter.flags = persistent_filter;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = static_cast<UINT32>(matches.size());
    filter.filterCondition = matches.data();
    // This filter only denies initial authorization. The Windows Firewall decides reauthorization.
    filter.action.type = FWP_ACTION_BLOCK;
    check_wfp(FwpmFilterAdd0(transaction.engine, &filter, nullptr, nullptr), "Add TCP initial authorization guard");
    transaction.commit();
}

// Remove any matching guard filter and sublayer in one transaction after validating their names.
void remove_tcp_guard(const RetainedTcp& connection, const std::wstring& name) {
    WfpTransaction transaction;
    const auto key = guard_key(connection.id);
    FWPM_FILTER0* filter = nullptr;
    const auto filter_result = FwpmFilterGetByKey0(transaction.engine, &key, &filter);
    if (filter_result != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) {
        check_wfp(filter_result, "Read TCP guard filter");
        const std::unique_ptr<FWPM_FILTER0, decltype(&free_wfp)> owned(filter, free_wfp);
        if (!owned->displayData.name || name != owned->displayData.name) {
            throw std::runtime_error("TCP guard filter ownership marker changed");
        }
        check_wfp(FwpmFilterDeleteByKey0(transaction.engine, &key), "Remove TCP guard filter");
    }
    FWPM_SUBLAYER0* sublayer = nullptr;
    const auto sublayer_result = FwpmSubLayerGetByKey0(transaction.engine, &key, &sublayer);
    if (sublayer_result != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)) {
        check_wfp(sublayer_result, "Read TCP guard sublayer");
        const std::unique_ptr<FWPM_SUBLAYER0, decltype(&free_wfp)> owned(sublayer, free_wfp);
        if (!owned->displayData.name || name != owned->displayData.name) {
            throw std::runtime_error("TCP guard sublayer ownership marker changed");
        }
        check_wfp(FwpmSubLayerDeleteByKey0(transaction.engine, &key), "Remove TCP guard sublayer");
    }
    transaction.commit();
}
}
