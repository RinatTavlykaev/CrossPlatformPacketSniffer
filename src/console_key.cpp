#include "console_key.h"

bool console_key::AttachConsoleIfNeeded()
{
#ifdef _WIN32
	if (!ISATTY(FILENO(stdin)))
	{
		// Try to create a console if it doesn't exist
		if (AllocConsole())
		{
			FILE* fp;
			freopen_s(&fp, "CONOUT$", "w", stdout);
			freopen_s(&fp, "CONOUT$", "w", stderr);
			freopen_s(&fp, "CONIN$", "r", stdin);
		}
	}
#endif

	if (!ISATTY(FILENO(stdin)))
	{
		return false;
	}
	else
	{
		return true;
	}
}

// Waiting for any key to be pressed in the console
void console_key::WaitForAnyKey(const std::string& par_message, bool par_isNeedEndl)
{
	// If there is still no interactive input - exit
	if (!AttachConsoleIfNeeded())
	{
#if defined(__APPLE__) && TARGET_OS_IPHONE
		std::cout << "\n[iOS] Console input not available on this platform.\n";
#elif defined(__ANDROID__)
		std::cout << "\n[Android] Console input not available on this platform.\n";
#else
		std::cout << "\nConsole input not available.\n";
#endif
		std::cout.flush();
		return;
	}

	std::cout << std::endl << par_message.c_str();
	std::cout.flush();

#ifdef _WIN32
	_getch();
#else
	termios oldt, newt;
	tcgetattr(STDIN_FILENO, &oldt);
	newt = oldt;
	newt.c_lflag &= ~(ICANON | ECHO);
	tcsetattr(STDIN_FILENO, TCSANOW, &newt);
	char ch;
	read(STDIN_FILENO, &ch, 1);
	tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif

	if (par_isNeedEndl)
	{
		std::cout << std::endl;
	}
}

// Waiting for number input in console
// Note: On error, returns "std::nullopt"
std::optional<int> console_key::WaitForNumberInput(const std::string& par_message, bool par_isNeedEndl)
{
	// If there is still no interactive input - exit
	if (!AttachConsoleIfNeeded())
	{
#if defined(__APPLE__) && TARGET_OS_IPHONE
		std::cout << "\n[iOS] Console input not available on this platform.\n";
#elif defined(__ANDROID__)
		std::cout << "\n[Android] Console input not available on this platform.\n";
#else
		std::cout << "\nConsole input not available.\n";
#endif
		std::cout.flush();
		return std::nullopt;
	}

	std::cout << std::endl << par_message.c_str();
	std::cout.flush();

	std::string buffer;
	char ch = 0;

#ifdef _WIN32
	// Windows: use _getch() in a loop
	while (true)
	{
		ch = _getch();

		if (ch == 10 || ch == 13) // "LF (line feed - new line)" or "CR (carriage return)"
		{
			break;
		}

		if (ch == 8 || ch == 127) // "BS (backspace)" or "DEL (delete)"
		{
			if (!buffer.empty())
			{
				buffer.pop_back();
				std::cout << "\b \b";
				std::cout.flush();
			}
			continue;
		}

		if (ch >= 48 && ch <= 57) // accept only digits ('0'...'9')
		{
			buffer.push_back(ch);
			std::cout << ch;
			std::cout.flush();
		}
	}
#else
	// Linux/Unix: switch terminal to non-canonical mode without echo
	termios oldt, newt;
	tcgetattr(STDIN_FILENO, &oldt);
	newt = oldt;
	newt.c_lflag &= ~(ICANON | ECHO);
	tcsetattr(STDIN_FILENO, TCSANOW, &newt);

	while (true)
	{
		if (read(STDIN_FILENO, &ch, 1) <= 0)
		{
			break;
		}

		if (ch == 10 || ch == 13) // "LF (line feed - new line)" or "CR (carriage return)"
		{
			break;
		}

		if (ch == 8 || ch == 127) // "BS (backspace)" or "DEL (delete)"
		{
			if (!buffer.empty())
			{
				buffer.pop_back();
				std::cout << "\b \b";
				std::cout.flush();
			}
			continue;
		}

		if (ch >= 48 && ch <= 57) // accept only digits ('0'...'9')
		{
			buffer.push_back(ch);
			std::cout << ch;
			std::cout.flush();
		}
	}

	// Restore terminal settings
	tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif

	if (par_isNeedEndl)
	{
		std::cout << std::endl;
	}

	// Convert collected digits to integer if not empty
	if (!buffer.empty())
	{
		try
		{
			int value = std::stoi(buffer);
			return value;
		}
		catch (...) // Exceptions ("std::invalid_argument", "std::out_of_range")
		{
			return std::nullopt;
		}
	}
	else
	{
		return std::nullopt; // no number entered
	}
}
