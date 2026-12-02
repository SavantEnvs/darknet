// Shared helpers for darknet's fuzz harnesses. darknet's public API (darknet.h / darknet.hpp) only
// takes file NAMES, so each harness writes its input to scratch files under $TMPDIR.
//
// Note on darknet_fatal_error(): darknet reports every invalid .cfg / .weights / side file by printing
// a message and calling std::abort() (src-lib/utils.cpp). That is upstream's documented error path; the
// harnesses do not hide it: such an input ends the process with SIGABRT (first project frame
// darknet_fatal_error()). Most random mutations of a .cfg hit one (any unknown key is fatal in
// find_unused_lines()), so every target restarts often; build.sh keeps process start-up cheap and the
// .cfg targets ship a dictionary of darknet's section names and keys.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// the original V2 C API (load_network_custom, network_predict_ptr, ...) is opt-in in darknet.h
#define DARKNET_INCLUDE_ORIGINAL_API
#include "darknet.hpp"
#include "darknet_cfg_and_state.hpp"

namespace fuzz
{
	inline std::string tmpdir()
	{
		const char * t = std::getenv("TMPDIR");
		return (t && *t) ? t : "/tmp";
	}

	/// Create a unique scratch file with the given suffix holding @p data; returns its path.
	inline std::string write_temp(const uint8_t * data, size_t size, const char * suffix)
	{
		std::string templ = tmpdir() + "/darknet_fuzz_XXXXXX" + suffix;
		std::string path = templ;
		const int fd = mkstemps(path.data(), (int)std::strlen(suffix));
		if (fd < 0) { std::perror("mkstemps"); std::abort(); }
		size_t off = 0;
		while (off < size)
		{
			const ssize_t n = write(fd, data + off, size - off);
			if (n <= 0) { std::perror("write"); std::abort(); }
			off += (size_t)n;
		}
		close(fd);
		return path;
	}

	/// darknet keeps its settings in a process-wide singleton; put it back to its initial state so
	/// each input's result depends only on that input.
	inline void reset_state()
	{
		Darknet::CfgAndState::get().reset();
		std::srand(0);
	}
}
