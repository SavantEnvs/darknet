// Fuzz darknet's command-line resolution: Darknet::parse_arguments(const VStr &) (darknet.hpp) ->
// CfgAndState::process_arguments, file-type guessing, stem globbing and the .weights header peek
// (darknet.cpp). The input is split on '\n' into arguments after a fixed argv[0].
//
// parse_arguments() resolves names against the current directory, so LLVMFuzzerInitialize() makes a
// scratch directory under $TMPDIR holding a small project (cars.cfg, cars.names, cars_best.weights,
// cars.data, an image and a sub-directory) and chdir()s there. These files are only read.
#include "fuzz_common.hpp"
#include <fstream>
#include <stdexcept>
#include <sys/stat.h>

static void write_file(const std::string & name, const std::string & content)
{
	std::ofstream ofs(name, std::ios::binary);
	ofs << content;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	fuzz::reset_state();
	std::string dir = fuzz::tmpdir() + "/darknet_args_XXXXXX";
	if (mkdtemp(dir.data()) == nullptr || chdir(dir.c_str()) != 0)
	{
		std::perror("darknet_args scratch dir");
		std::abort();
	}
	write_file("cars.cfg",
		"[net]\nwidth=32\nheight=32\nchannels=3\n\n"
		"[convolutional]\nfilters=18\nsize=1\nactivation=linear\n\n"
		"[yolo]\nmask=0,1,2\nanchors=1,2,3,4,5,6\nclasses=1\nnum=3\n");
	write_file("cars.names", "car\n");
	write_file("cars.data", "classes=1\nnames=cars.names\n");
	// .weights header: major, minor, revision (int32), images seen (uint64), then floats
	std::string w;
	const int32_t hdr[3] = {0, 2, 5};
	const uint64_t seen = 0;
	w.append((const char *)hdr, sizeof(hdr));
	w.append((const char *)&seen, sizeof(seen));
	w.append(std::string(72 * sizeof(float), '\0'));
	write_file("cars_best.weights", w);
	write_file("cars.jpg", "\xff\xd8\xff\xe0");
	mkdir("cars_images", 0755);
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
	fuzz::reset_state();
	Darknet::VStr v;
	v.push_back("darknet");
	std::string cur;
	for (size_t i = 0; i < size; i ++)
	{
		if (data[i] == '\n')
		{
			v.push_back(cur);
			cur.clear();
		}
		else
		{
			cur.push_back((char)data[i]);
		}
	}
	if (not cur.empty())
	{
		v.push_back(cur);
	}
	try
	{
		Darknet::Parms parms = Darknet::parse_arguments(v);
		(void)parms;
	}
	catch (const std::exception &)
	{
		// parse_arguments() reports some bad arguments by throwing
	}
	return 0;
}
