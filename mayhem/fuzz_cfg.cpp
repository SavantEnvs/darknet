// Fuzz darknet's network configuration (.cfg) parser through the public C API:
// load_network_custom(cfg, NULL, 0, 1) -> CfgFile::read (line parser), create_network,
// parse_net_section and every parse_*_section / make_*_layer, then free_network_ptr().
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	fuzz::reset_state();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
	// CfgFile::create_network()'s contract (src-lib/darknet_cfg.cpp): a .cfg without a [net] or [network]
	// section is a fatal error by design ("cannot create a network from empty configuration file",
	// "does not contain a [net] or [network] section"). Reject such inputs instead of reporting
	// upstream's deliberate abort for them; everything else goes to the parser untouched.
	const std::string text((const char *)data, size);
	if (text.find("[net]") == std::string::npos && text.find("[network]") == std::string::npos)
	{
		return -1;
	}
	fuzz::reset_state();
	const std::string cfg = fuzz::write_temp(data, size, ".cfg");
	DarknetNetworkPtr net = load_network_custom(cfg.c_str(), nullptr, 0, 1);
	if (net)
	{
		free_network_ptr(net);
	}
	unlink(cfg.c_str());
	return 0;
}
