#include "win_support.hpp"
#include "dynamic_firewall_win.hpp"
#include "state.hpp"

#include <winsock2.h>
#include <initguid.h>
#include <fwpmu.h>
#include <netfw.h>

#include <array>
#include <map>
#include <utility>

namespace zeitgeist {
namespace {
using Clock = std::chrono::steady_clock;

struct Profile {
    NET_FW_PROFILE_TYPE2 mask;
    UINT32 id;
};

// WFP profile IDs are distinct from the Windows Firewall profile mask.
constexpr std::array<Profile, 3> profiles{{
    {NET_FW_PROFILE2_PUBLIC, 1},
    {NET_FW_PROFILE2_PRIVATE, 2},
    {NET_FW_PROFILE2_DOMAIN, 3}
}};

void check_wfp(DWORD status, const char* operation) {
    if (status != ERROR_SUCCESS) throw windows_error(operation, status);
}

void check_policy(HRESULT status, const char* operation) {
    if (FAILED(status)) throw windows_error(operation, static_cast<DWORD>(status));
}

class FirewallPolicy {
public:
    FirewallPolicy() {
        check_policy(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "Initialize firewall COM");
        const auto status = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                            __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy_));
        if (FAILED(status)) {
            CoUninitialize();
            check_policy(status, "Open Windows Firewall policy");
        }
    }

    ~FirewallPolicy() {
        policy_->Release();
        CoUninitialize();
    }

    FirewallPolicy(const FirewallPolicy&) = delete;
    FirewallPolicy& operator=(const FirewallPolicy&) = delete;

    long active_profiles() const {
        NET_FW_MODIFY_STATE state{};
        check_policy(policy_->get_LocalPolicyModifyState(&state), "Read effective firewall policy");
        if (state != NET_FW_MODIFY_STATE_OK) {
            throw std::runtime_error("Effective policy prevents local inbound firewall exceptions");
        }

        long active = 0;
        check_policy(policy_->get_CurrentProfileTypes(&active), "Read active firewall profiles");
        active &= NET_FW_PROFILE2_PUBLIC | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_DOMAIN;
        if (active == 0) throw std::runtime_error("No active firewall profile found");
        for (const auto profile : profiles) {
            if ((active & profile.mask) == 0) continue;
            VARIANT_BOOL enabled = VARIANT_FALSE;
            VARIANT_BOOL blocked = VARIANT_FALSE;
            check_policy(policy_->get_FirewallEnabled(profile.mask, &enabled), "Read firewall enabled state");
            check_policy(policy_->get_BlockAllInboundTraffic(profile.mask, &blocked), "Read inbound firewall policy");
            if (enabled != VARIANT_TRUE || blocked == VARIANT_TRUE) {
                throw std::runtime_error("Active firewall profiles must be enabled and allow inbound exceptions");
            }
        }
        return active;
    }

private:
    INetFwPolicy2* policy_ = nullptr;
};

class Transaction {
public:
    explicit Transaction(HANDLE engine) : engine_(engine) {
        check_wfp(FwpmTransactionBegin0(engine_, 0), "Begin firewall transaction");
    }
    ~Transaction() {
        if (engine_ != nullptr) FwpmTransactionAbort0(engine_);
    }

    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    void commit() {
        check_wfp(FwpmTransactionCommit0(engine_), "Commit firewall transaction");
        engine_ = nullptr;
    }

private:
    HANDLE engine_;
};

UINT32 host_address(const Ipv4& bytes) {
    return (static_cast<UINT32>(bytes[0]) << 24) | (static_cast<UINT32>(bytes[1]) << 16) |
           (static_cast<UINT32>(bytes[2]) << 8) | bytes[3];
}

UINT64 add_filter(HANDLE engine, const Peer& peer, std::uint16_t port, UINT8 protocol, UINT32 profile) {
    const std::array<GUID, 5> keys{FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                  FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_CURRENT_PROFILE_ID,
                                  FWPM_CONDITION_IP_LOCAL_PORT};
    std::array<FWPM_FILTER_CONDITION0, keys.size()> conditions{};
    for (std::size_t i = 0; i < conditions.size(); ++i) {
        conditions[i].fieldKey = keys[i];
        conditions[i].matchType = FWP_MATCH_EQUAL;
    }
    conditions[0].conditionValue.type = FWP_UINT32;
    conditions[0].conditionValue.uint32 = host_address(peer.local);
    conditions[1].conditionValue.type = FWP_UINT32;
    conditions[1].conditionValue.uint32 = host_address(peer.remote);
    conditions[2].conditionValue.type = FWP_UINT8;
    conditions[2].conditionValue.uint8 = protocol;
    conditions[3].conditionValue.type = FWP_UINT32;
    conditions[3].conditionValue.uint32 = profile;
    conditions[4].conditionValue.type = FWP_UINT16;
    conditions[4].conditionValue.uint16 = port;

    wchar_t name[] = L"Zeitgeist temporary inbound grant";
    FWPM_FILTER0 filter{};
    filter.displayData.name = name;
    filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    filter.subLayerKey = FWPM_SUBLAYER_MPSSVC_WF;
    // On Server 2019, ordinary Windows Firewall inbound Allow rules use range 9,
    // above the default inbound block and below explicit Block rules in range 10.
    // Keep the default soft Permit behavior so blocks in other sublayers still apply.
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = 9;
    filter.numFilterConditions = port == 0 ? 4 : 5;
    filter.filterCondition = conditions.data();
    filter.action.type = FWP_ACTION_PERMIT;
    UINT64 id = 0;
    check_wfp(FwpmFilterAdd0(engine, &filter, nullptr, &id), "Add temporary inbound firewall filter");
    return id;
}

struct FilterIds {
    std::array<UINT64, 2 * profiles.size()> ids{};
    std::size_t count = 0;
};
}

struct DynamicFirewall::Impl {
    FirewallPolicy policy;
    HANDLE engine = nullptr;
    std::multimap<Clock::time_point, FilterIds> grants;

    Impl() {
        policy.active_profiles();

        wchar_t name[] = L"Zeitgeist firewall grants";
        FWPM_SESSION0 session{};
        session.displayData.name = name;
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 1000;
        check_wfp(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "Open dynamic firewall session");
    }

    ~Impl() { close(); }

    void close() noexcept {
        if (engine != nullptr) {
            FwpmEngineClose0(engine);
            engine = nullptr;
        }
        grants.clear();
    }
};

DynamicFirewall::DynamicFirewall() : impl_(std::make_unique<Impl>()) {}
DynamicFirewall::~DynamicFirewall() = default;

void DynamicFirewall::grant(const Peer& peer, std::uint16_t port, std::chrono::seconds duration) {
    if (impl_->engine == nullptr) throw std::runtime_error("Dynamic firewall session is closed");
    const auto active = impl_->policy.active_profiles();
    const auto now = Clock::now();
    if (duration <= std::chrono::seconds::zero() ||
        duration > std::chrono::duration_cast<std::chrono::seconds>(Clock::time_point::max() - now)) {
        throw std::invalid_argument("Invalid firewall grant duration");
    }
    const auto grant = impl_->grants.emplace(now, FilterIds{});
    try {
        Transaction transaction(impl_->engine);
        auto& filters = grant->second;
        for (const auto profile : profiles) {
            if ((active & profile.mask) == 0) continue;
            filters.ids[filters.count++] = add_filter(impl_->engine, peer, port, IPPROTO_TCP, profile.id);
            filters.ids[filters.count++] = add_filter(impl_->engine, peer, port, IPPROTO_UDP, profile.id);
        }
        transaction.commit();
    } catch (...) {
        impl_->grants.erase(grant);
        throw;
    }
    // Reserve storage before installing filters, then measure the grant from activation.
    auto installed = impl_->grants.extract(grant);
    installed.key() = Clock::now() + duration;
    impl_->grants.insert(std::move(installed));
}

void DynamicFirewall::expire() {
    auto& grants = impl_->grants;
    if (grants.empty()) return;
    const auto first_live = grants.upper_bound(Clock::now());
    if (first_live == grants.begin()) return;
    try {
        Transaction transaction(impl_->engine);
        for (auto grant = grants.begin(); grant != first_live; ++grant) {
            const auto& filters = grant->second;
            for (std::size_t i = 0; i < filters.count; ++i) {
                const auto status = FwpmFilterDeleteById0(impl_->engine, filters.ids[i]);
                if (status != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) {
                    check_wfp(status, "Delete expired inbound firewall filter");
                }
            }
        }
        transaction.commit();
    } catch (...) {
        // Close the dynamic session to revoke every grant if an expired grant cannot be removed.
        impl_->close();
        throw;
    }
    grants.erase(grants.begin(), first_live);
}
}
