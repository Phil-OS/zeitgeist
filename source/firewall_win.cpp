#include "win_support.hpp"
#include "firewall_win.hpp"
#include "tcp_retention_win.hpp"

#include <netfw.h>
#include <oleauto.h>

#include <iomanip>
#include <sstream>

namespace zeitgeist {
namespace {
constexpr HRESULT absent = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);

// Convert a failing COM result into an exception with the operation and HRESULT.
void verify(HRESULT status, const char* operation) {
    if (SUCCEEDED(status)) return;
    std::ostringstream message;
    message << operation << " failed (HRESULT 0x" << std::hex << static_cast<std::uint32_t>(status) << ')';
    throw std::runtime_error(message.str());
}

struct Apartment {
    // Initialize multithreaded COM on the calling thread.
    Apartment() { verify(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "Initialize firewall COM"); }
    // Balance this apartment's COM initialization.
    ~Apartment() { CoUninitialize(); }
};

template <typename T>
struct Com {
    T* pointer = nullptr;
    // Release the owned interface reference at scope exit.
    ~Com() { if (pointer != nullptr) pointer->Release(); }
    // Borrow the interface pointer to call a COM method.
    T* operator->() const noexcept { return pointer; }
};

class Bstr {
public:
    // Start with a null BSTR for use as a COM output parameter.
    Bstr() = default;
    // Allocate a BSTR from an ASCII rule name, description, or property value.
    explicit Bstr(std::string_view value) : value_(SysAllocString(widen_ascii(value).c_str())) {
        if (value_ == nullptr) throw std::bad_alloc();
    }
    // Release the allocated or COM-provided BSTR.
    ~Bstr() { SysFreeString(value_); }
    // Borrow the BSTR for a COM input parameter.
    BSTR get() const noexcept { return value_; }
    // Expose the storage for a BSTR written by a COM method.
    BSTR* out() noexcept { return &value_; }
    // View the string at its recorded length, treating a null BSTR as empty.
    std::wstring_view view() const noexcept {
        return value_ == nullptr ? std::wstring_view{} : std::wstring_view(value_, SysStringLen(value_));
    }
private:
    BSTR value_ = nullptr;
};
}

struct WindowsFirewall::Impl {
    Apartment apartment;
    Com<INetFwPolicy2> policy;
    Com<INetFwRules> rules;
    ServerId installation;
    std::string owner;

    // Open policy and rule interfaces and derive the installation's ownership marker.
    explicit Impl(ServerId id) : installation(id), owner("Zeitgeist SPA " + hex_id(id)) {
        verify(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy.pointer)), "Open Windows Firewall policy");
        verify(policy->get_Rules(&rules.pointer), "Read Windows Firewall rules");
    }

    // Return the active domain, private, and public profile mask.
    long profiles() {
        long active = 0;
        verify(policy->get_CurrentProfileTypes(&active), "Read active firewall profiles");
        active &= NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC;
        if (active == 0) throw std::runtime_error("No active firewall profile found");
        return active;
    }
};

// Create the firewall backend with an installation-specific policy context.
WindowsFirewall::WindowsFirewall(ServerId installation) : impl_(std::make_unique<Impl>(installation)) {}
// Destroy the interfaces before the policy context leaves its COM apartment.
WindowsFirewall::~WindowsFirewall() = default;

// Check that local policy allows rule changes and every active profile has the firewall enabled.
void WindowsFirewall::verify_live_policy() {
    NET_FW_MODIFY_STATE state{};
    verify(impl_->policy->get_LocalPolicyModifyState(&state), "Read effective local firewall policy");
    if (state != NET_FW_MODIFY_STATE_OK) throw std::runtime_error("Effective policy prevents local firewall allow rules");
    const auto active = impl_->profiles();
    for (const auto profile : {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC}) {
        if ((active & profile) == 0) continue;
        VARIANT_BOOL enabled = VARIANT_FALSE;
        verify(impl_->policy->get_FirewallEnabled(profile, &enabled), "Read firewall enabled state");
        if (enabled != VARIANT_TRUE) throw std::runtime_error("Enable Windows Firewall on all active profiles for the POC");
    }
}

namespace {
// Create an enabled inbound rule scoped to the peer, transport, and any specified ports.
void add_allow(INetFwRules* rules, const Bstr& name, std::string_view owner, long profiles, const Peer& peer,
               Transport transport, std::uint16_t local_port, std::uint16_t remote_port = 0) {
    Com<INetFwRule> existing;
    const auto found = rules->Item(name.get(), &existing.pointer);
    if (SUCCEEDED(found)) throw std::runtime_error("Refusing to replace an existing firewall rule");
    if (found != absent) verify(found, "Check firewall rule name");

    Com<INetFwRule> rule;
    verify(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                            __uuidof(INetFwRule), reinterpret_cast<void**>(&rule.pointer)), "Create firewall rule");
    verify(rule->put_Name(name.get()), "Set firewall rule name");
    verify(rule->put_Description(Bstr(owner).get()), "Mark firewall rule ownership");
    verify(rule->put_Protocol(transport == Transport::tcp ? NET_FW_IP_PROTOCOL_TCP : NET_FW_IP_PROTOCOL_UDP),
           "Set firewall protocol");
    if (local_port != 0) {
        verify(rule->put_LocalPorts(Bstr(std::to_string(local_port)).get()), "Set service port");
    }
    if (remote_port != 0) {
        verify(rule->put_RemotePorts(Bstr(std::to_string(remote_port)).get()), "Set client port");
    }
    verify(rule->put_LocalAddresses(Bstr(ipv4_text(peer.local)).get()), "Set local firewall address");
    verify(rule->put_RemoteAddresses(Bstr(ipv4_text(peer.remote)).get()), "Set remote firewall address");
    verify(rule->put_Profiles(profiles), "Set active firewall profiles");
    verify(rule->put_Direction(NET_FW_RULE_DIR_IN), "Set inbound direction");
    verify(rule->put_Action(NET_FW_ACTION_ALLOW), "Set ordinary Allow action");
    verify(rule->put_Enabled(VARIANT_TRUE), "Enable firewall rule");
    verify(rules->Add(rule.pointer), "Apply Windows Firewall rule");
}

// Delete a matching owned rule and optionally check its previous active-profile coverage.
bool remove_allow(INetFwRules* rules, const Bstr& name, std::string_view expected_owner,
                  INetFwPolicy2* policy = nullptr) {
    Com<INetFwRule> rule;
    const auto found = rules->Item(name.get(), &rule.pointer);
    if (found == absent) return false;
    verify(found, "Look up firewall rule for cleanup");
    Bstr owner;
    verify(rule->get_Description(owner.out()), "Read firewall rule ownership");
    if (owner.view() != widen_ascii(expected_owner)) throw std::runtime_error("Firewall rule ownership marker changed");
    VARIANT_BOOL enabled = VARIANT_FALSE;
    long rule_profiles = 0, active_profiles = 0;
    const bool was_active = policy && SUCCEEDED(rule->get_Enabled(&enabled)) && enabled == VARIANT_TRUE &&
                            SUCCEEDED(rule->get_Profiles(&rule_profiles)) &&
                            SUCCEEDED(policy->get_CurrentProfileTypes(&active_profiles)) && active_profiles != 0 &&
                            (rule_profiles & active_profiles) == active_profiles;
    verify(rules->Remove(name.get()), "Remove Windows Firewall rule");
    return was_active;
}

// Derive a stable retained-flow rule name from the installation and flow IDs.
std::string retained_rule_name(const ServerId& installation, const GrantId& flow) {
    return "Zeitgeist-TCP-Flow-" + hex_id(installation) + '-' + hex_id(flow);
}
}

// Apply a grant to the active profiles with the grant's local service port.
void WindowsFirewall::add(const Grant& grant, Transport transport) {
    add_allow(impl_->rules.pointer, Bstr(rule_name(impl_->installation, grant.id, transport)), impl_->owner,
              impl_->profiles(), grant.peer, transport, grant.port);
}

// Remove the grant rule and check previous profile coverage for TCP retention.
bool WindowsFirewall::remove(const Grant& grant, Transport transport) {
    return remove_allow(impl_->rules.pointer, Bstr(rule_name(impl_->installation, grant.id, transport)),
                        impl_->owner, transport == Transport::tcp ? impl_->policy.pointer : nullptr);
}

// Read established IPv4 flows from the Windows TCP table.
std::vector<TcpFlow> WindowsFirewall::established_tcp() { return ipv4_established_tcp(); }

// Install the initial-authorization guard before allowing the retained flow's exact endpoints.
void WindowsFirewall::add_retained_tcp(const RetainedTcp& connection) {
    const auto name = retained_rule_name(impl_->installation, connection.id);
    const auto& flow = connection.flow;
    add_tcp_guard(connection, widen_ascii(name));
    add_allow(impl_->rules.pointer, Bstr(name), impl_->owner, impl_->profiles(), flow.peer, Transport::tcp,
              flow.local_port, flow.remote_port);
}

// Remove the retained flow's allow rule before lifting its initial-authorization guard.
void WindowsFirewall::remove_retained_tcp(const RetainedTcp& connection) {
    const auto name = retained_rule_name(impl_->installation, connection.id);
    remove_allow(impl_->rules.pointer, Bstr(name), impl_->owner);
    remove_tcp_guard(connection, widen_ascii(name));
}
}
