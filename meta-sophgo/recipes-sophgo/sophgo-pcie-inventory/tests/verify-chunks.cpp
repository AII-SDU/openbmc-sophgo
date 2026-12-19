// Host harness. Compile with the patched pcietopo.cpp (without its includes)
// inserted at the marker. Mock only the ipmid API, logging and bus transport.
#include <cassert>
#include <cstdint>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
namespace boost { namespace system = std; }
namespace phosphor::logging {
enum class level { ERR };
template<level> void log(const char*, int) {}
int entry(const char*, const char*) { return 0; }
}
namespace ipmi {
struct Bus {
    std::vector<uint8_t> received;
    bool fail = false;
    template<typename T>
    void yield_method_call(int, std::error_code& ec, std::string service,
                           std::string path, std::string iface, std::string method,
                           const std::vector<uint8_t>& bytes) {
        assert(service == "xyz.openbmc_project.PCIeInventory");
        assert(path == "/xyz/openbmc_project/pcie");
        assert(iface == service + ".Manager" && method == "Update");
        if (fail) ec = std::make_error_code(std::errc::io_error);
        else received = bytes;
    }
};
struct Context { using ptr = Context*; Bus* bus; int yield = 0; };
template<typename...> using RspType = int;
int responseSuccess() { return 0; }
int responseReqDataLenInvalid() { return 0xc7; }
int responseInvalidFieldRequest() { return 0xcc; }
int responseUnspecifiedError() { return 0xff; }
constexpr int prioOpenBmcBase = 0;
enum class Privilege { Admin };
template<typename F> void registerHandler(int, int net, int cmd, Privilege p, F) {
    assert(net == 0x30 && cmd == 0x54 && p == Privilege::Admin);
}
}
// INSERT_HANDLER
int main() {
    ipmi::Bus bus;
    ipmi::Context ctx{&bus};
    auto write = ipmiPcieTopoWrite;
    assert(write(&ctx, 0, 0, 0, {}) == 0xc7);
    assert(write(&ctx, 201, 0, 201, std::vector<uint8_t>(201)) == 0xc7);
    assert(write(&ctx, 3, 0, 2, {'P'}) == 0xc7);
    assert(write(&ctx, 3, 0, 1, {'P'}) == 0);
    assert(write(&ctx, 3, 2, 1, {1}) == 0xcc);
    assert(write(&ctx, 3, 0, 2, {'P', 'T'}) == 0);
    assert(bus.received.empty());
    assert(write(&ctx, 3, 2, 1, {1}) == 0);
    assert(bus.received == std::vector<uint8_t>({'P', 'T', 1}));
    assert(write(&ctx, 3, 2, 1, {1}) == 0xcc);
    bus.fail = true;
    assert(write(&ctx, 3, 0, 3, {'P', 'T', 1}) == 0xff);
}
