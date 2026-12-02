// Fuzz darknet's .cfg + .weights loading and a forward pass, through the public C API:
// load_network_custom(cfg, weights, 0, 1) -> weights.cpp load_weights_upto / load_*_weights, then
// network_predict_ptr() on a zero image (forward pass of every layer: route/shortcut/yolo indices...),
// get_network_boxes() + free_detections().
//
// Input layout: 4-byte little-endian length N, then N bytes of .cfg text, then the .weights bytes.
// Weights whose length does not match the cfg are rejected (-1); see the precondition below.
#include "fuzz_common.hpp"
#include "darknet_internal.hpp"
#include <vector>

namespace
{
	/// Number of floats load_weights_upto() (src-lib/weights.cpp) reads for @p net, or -1 if a layer
	/// uses something this mirror does not model (dontload / dontloadscales, unknown counts).
	int64_t expected_weight_floats(const Darknet::Network & net)
	{
		auto conv = [](const Darknet::Layer & l) -> int64_t
		{	// load_convolutional_weights(): biases, [scales, rolling mean, rolling variance], weights
			return (int64_t)l.n * (l.batch_normalize ? 4 : 1) + l.nweights;
		};
		auto conn = [](const Darknet::Layer & l) -> int64_t
		{	// load_connected_weights(): biases, weights, [scales, rolling mean, rolling variance]
			return (int64_t)l.outputs * (l.batch_normalize ? 4 : 1) + (int64_t)l.outputs * l.inputs;
		};
		auto bad = [](const Darknet::Layer * l) { return l == nullptr || l->dontload || l->dontloadscales || l->n < 0 || l->nweights < 0 || l->outputs < 0 || l->inputs < 0; };
		int64_t total = 0;
		for (int i = 0; i < net.n; ++i)
		{
			const Darknet::Layer & l = net.layers[i];
			if (bad(&l)) return -1;
			switch (l.type)
			{
				case Darknet::ELayerType::CONVOLUTIONAL:	if (l.share_layer == nullptr) total += conv(l);	break;
				case Darknet::ELayerType::SHORTCUT:			if (l.nweights > 0) total += l.nweights;			break;
				case Darknet::ELayerType::CONNECTED:		total += conn(l);								break;
				case Darknet::ELayerType::CRNN:
					if (bad(l.input_layer) || bad(l.self_layer) || bad(l.output_layer)) return -1;
					total += conv(*l.input_layer) + conv(*l.self_layer) + conv(*l.output_layer);
					break;
				case Darknet::ELayerType::RNN:
					if (bad(l.input_layer) || bad(l.self_layer) || bad(l.output_layer)) return -1;
					total += conn(*l.input_layer) + conn(*l.self_layer) + conn(*l.output_layer);
					break;
				case Darknet::ELayerType::LSTM:
					for (const Darknet::Layer * s : {l.wf, l.wi, l.wg, l.wo, l.uf, l.ui, l.ug, l.uo})
					{
						if (bad(s)) return -1;
						total += conn(*s);
					}
					break;
				default:
					break;
			}
		}
		return total;
	}
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	fuzz::reset_state();
	return 0;
}

// weak: the -standalone reproducer has no libFuzzer runtime (and never calls the mutator)
extern "C" __attribute__((weak)) size_t LLVMFuzzerMutate(uint8_t * data, size_t size, size_t max_size);

// Mutation focus (engine side only; it never changes what LLVMFuzzerTestOneInput accepts). Most cfg
// mutations end in darknet_fatal_error() -> abort() (any unknown key is fatal; fuzz_cfg fuzzes the
// cfg on its own), so a mutation of the whole input almost always restarts the process. 31 times out
// of 32 mutate only the .weights bytes and keep their length, so the input still matches its cfg and
// reaches load_weights_upto() and the forward pass; otherwise use libFuzzer's normal mutation.
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t * data, size_t size, size_t max_size, unsigned int seed)
{
	if (size >= 4 && (seed & 31) != 0)
	{
		const uint32_t cfg_len = (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
		if (cfg_len <= size - 4 && size - 4 - cfg_len > 0)
		{
			uint8_t * w = data + 4 + cfg_len;
			const size_t wsize = size - 4 - cfg_len;
			std::vector<uint8_t> orig(w, w + wsize);
			const size_t n = LLVMFuzzerMutate(w, wsize, wsize);
			if (n < wsize)
			{
				std::memcpy(w + n, orig.data() + n, wsize - n);
			}
			return size;
		}
	}
	return LLVMFuzzerMutate(data, size, max_size);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
	if (size < 4)
	{
		return -1;
	}
	const uint32_t cfg_len = (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	if (cfg_len > size - 4)
	{
		return -1;
	}
	fuzz::reset_state();
	const std::string cfg = fuzz::write_temp(data + 4, cfg_len, ".cfg");

	// Library precondition, from load_weights_upto() (src-lib/weights.cpp): a .weights file must be
	// exactly as long as its .cfg says. A short file is fatal in xfread() ("expected to read %lu
	// fields"), a long one after the loop ("weights file is larger than expected"); both end in
	// darknet_fatal_error() -> abort(). So parse the cfg alone first (the same parse_network_cfg_custom()
	// load_network_custom() runs) and reject (-1) weights of any other length. The header is 12 bytes
	// (major, minor, revision) plus an 8-byte "seen" when major*10+minor >= 2, else 4 bytes. Nets with
	// dontload/dontloadscales layers are not filtered.
	const uint8_t * wdata = data + 4 + cfg_len;
	const size_t wsize = size - 4 - cfg_len;
	{
		DarknetNetworkPtr probe = load_network_custom(cfg.c_str(), nullptr, 0, 1);
		const int64_t floats = probe ? expected_weight_floats(*(const Darknet::Network *)probe) : -1;
		if (probe) free_network_ptr(probe);
		if (floats >= 0)
		{
			if (wsize < 12)
			{
				unlink(cfg.c_str());
				return -1;
			}
			int major = 0, minor = 0;
			std::memcpy(&major, wdata, sizeof(int));
			std::memcpy(&minor, wdata + 4, sizeof(int));
			const int64_t version = (int64_t)major * 10 + minor;
			// (upstream computes major * 10 + minor in int; when that overflows, leave the input alone)
			const bool overflows = version > INT32_MAX || version < INT32_MIN;
			const int64_t seen = (version >= 2) ? 8 : 4;
			if (!overflows && (int64_t)wsize != 12 + seen + floats * (int64_t)sizeof(float))
			{
				unlink(cfg.c_str());
				return -1;
			}
		}
	}
	fuzz::reset_state();
	const std::string weights = fuzz::write_temp(wdata, wsize, ".weights");

	DarknetNetworkPtr net = load_network_custom(cfg.c_str(), weights.c_str(), 0, 1);
	if (net)
	{
		int w = 0, h = 0, c = 0;
		darknet_network_dimensions(net, &w, &h, &c);
		// Cost bound, not a library precondition: a forward pass is proportional to the input size
		// (every layer's w*h scales with it), and at fuzzing speed with ASan a 416x416 net takes
		// seconds per exec. Only run the forward pass for inputs up to 128x128x3 (batch is 1:
		// load_network_custom(..., 1)); larger nets are still parsed and their weights loaded.
		const size_t n = (w > 0 && h > 0 && c > 0) ? (size_t)w * (size_t)h * (size_t)c : 0;
		if (n > 0 && n <= 128u * 128u * 3u)
		{
			std::vector<float> input(n, 0.5f);
			network_predict_ptr(net, input.data());
			int nboxes = 0;
			DarknetDetection * dets = get_network_boxes(net, w, h, 0.25f, 0.5f, nullptr, 1, &nboxes, 0);
			free_detections(dets, nboxes);
		}
		free_network_ptr(net);
	}
	unlink(cfg.c_str());
	unlink(weights.c_str());
	return 0;
}
