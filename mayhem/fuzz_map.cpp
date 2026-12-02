// Fuzz darknet's class-map side file (map=) — utils.cpp read_map() — and its use, the way upstream reads
// and uses it:
//  * a fixed .cfg whose [region] layer names the fuzzed file as `map=` (darknet_cfg.cpp
//    parse_region_section; [yolo] / [Gaussian_yolo] call read_map() the same way), loaded with
//    load_network_custom();
//  * as `detector valid` does (src-cli/detector.cpp: map = read_map(mapf)), the map is read again and
//    handed to get_network_boxes() after one forward pass. The [region] layer carries a fixed flat
//    hierarchy (tree=, 200 classes) because get_region_detections() only consults the map for a
//    hierarchical (softmax_tree) region layer, where it reads map[0..199] — the coco9k mapping.
#include "fuzz_common.hpp"
#include "utils.hpp"
#include <vector>

namespace
{
	constexpr int kClasses = 200; // get_region_detections() reads map[j] for j < 200
	std::string g_tree;            // fixed, read-only hierarchy file written once in Initialize
	// The fixed net is 32x32 (create_network requires a multiple of 32 for a [region] net) and keeps one
	// layer with w>1 && h>1 (create_network divides by their count, avg_outputs / avg_counter); a
	// [maxpool] then shrinks it to the 1x1 [region] grid so each exec stays cheap.
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	fuzz::reset_state();
	std::string tree;
	for (int i = 0; i < kClasses; i ++)
	{
		tree += "c" + std::to_string(i) + " -1\n";
	}
	g_tree = fuzz::write_temp((const uint8_t *)tree.data(), tree.size(), ".tree");
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
	fuzz::reset_state();
	const std::string map = fuzz::write_temp(data, size, ".map");
	const std::string cfg_text =
		"[net]\nbatch=1\nwidth=32\nheight=32\nchannels=3\n\n"
		"[convolutional]\nfilters=8\nsize=1\nstride=1\nactivation=leaky\n\n"
		"[maxpool]\nsize=32\nstride=32\n\n"
		"[convolutional]\nfilters=" + std::to_string(kClasses + 4 + 1) + "\nsize=1\nstride=1\nactivation=linear\n\n"
		"[region]\nclasses=" + std::to_string(kClasses) + "\ncoords=4\nnum=1\nsoftmax=1\n"
		"tree=" + g_tree + "\nmap=" + map + "\n";
	const std::string cfg = fuzz::write_temp((const uint8_t *)cfg_text.data(), cfg_text.size(), ".cfg");

	DarknetNetworkPtr net = load_network_custom(cfg.c_str(), nullptr, 0, 1);
	if (net)
	{
		std::vector<float> input(32 * 32 * 3, 0.5f);
		network_predict_ptr(net, input.data());
		int * m = read_map(map.c_str());
		int nboxes = 0;
		DarknetDetection * dets = get_network_boxes(net, 32, 32, 0.0f, 0.5f, m, 1, &nboxes, 0);
		free_detections(dets, nboxes);
		free(m);
		free_network_ptr(net);
	}
	unlink(cfg.c_str());
	unlink(map.c_str());
	return 0;
}
