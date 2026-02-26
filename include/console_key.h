#pragma once
#ifndef CONSOLE_KEY_H
#define CONSOLE_KEY_H

#include <iostream>
#include <string>
#include <optional>

#ifdef _WIN32
#include <windows.h>
#include <conio.h>
#include <io.h>
#include <fcntl.h>
#define ISATTY _isatty
#define FILENO _fileno
#else
#include <termios.h>
#include <unistd.h>
#define ISATTY isatty
#define FILENO fileno
#endif

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

namespace console_key
{
	bool AttachConsoleIfNeeded();

	// Waiting for any key to be pressed in the console
	void WaitForAnyKey(const std::string& par_message = "Press any key to exit...\n", bool par_isNeedEndl = true);

	// Waiting for number input in console
	// Note: On error, returns "std::nullopt"
	std::optional<int> WaitForNumberInput(const std::string& par_message = "Enter a number: ", bool par_isNeedEndl = true);
}
#endif // !CONSOLE_KEY_H
