// Fuzz darknet's hierarchy side file (tree=) — tree.cpp read_tree() — the way a network loads it:
// a fixed .cfg whose [softmax] layer names the fuzzed file as `tree=`, loaded with
// load_network_custom(), then one forward pass so the hierarchical softmax uses the parsed tree.
#include "fuzz_common.hpp"
#include <vector>

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	fuzz::reset_state();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
	fuzz::reset_state();
	const std::string tree = fuzz::write_temp(data, size, ".tree");
	const std::string cfg_text =
		"[net]\nbatch=1\nwidth=4\nheight=4\nchannels=3\n\n"
		"[convolutional]\nfilters=16\nsize=1\nstride=1\nactivation=linear\n\n"
		"[avgpool]\n\n"
		"[softmax]\ngroups=1\ntree=" + tree + "\n";
	const std::string cfg = fuzz::write_temp((const uint8_t *)cfg_text.data(), cfg_text.size(), ".cfg");

	DarknetNetworkPtr net = load_network_custom(cfg.c_str(), nullptr, 0, 1);
	if (net)
	{
		std::vector<float> input(4 * 4 * 3, 0.5f);
		network_predict_ptr(net, input.data());
		free_network_ptr(net);
	}
	unlink(cfg.c_str());
	unlink(tree.c_str());
	return 0;
}
