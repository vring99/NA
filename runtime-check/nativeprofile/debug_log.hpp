#pragma once
#ifndef NATIVEPROFILE_DEBUG
#define NATIVEPROFILE_DEBUG 0
#endif

// Compile detailed diagnostics out of Release, including argument evaluation and format strings.
#if NATIVEPROFILE_DEBUG
#define NP_DEBUG_LOG(...) __android_log_print(ANDROID_LOG_INFO, kTag, __VA_ARGS__)
#else
#define NP_DEBUG_LOG(...) ((void)0)
#endif
