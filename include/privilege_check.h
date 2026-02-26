#pragma once
#ifndef PRIVILEGE_CHECK_H
#define PRIVILEGE_CHECK_H

#if defined(_WIN32)
#include <windows.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#endif

namespace privilege_check
{
	bool IsElevated();
}

#endif // !PRIVILEGE_CHECK_H
