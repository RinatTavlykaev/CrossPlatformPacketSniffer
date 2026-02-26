#include "privilege_check.h"

bool privilege_check::IsElevated()
{
#if defined(_WIN32)
	BOOL fRet = FALSE;
	HANDLE hToken = NULL;
	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
	{
		TOKEN_ELEVATION elevation;
		DWORD dwSize;
		if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &dwSize))
		{
			fRet = elevation.TokenIsElevated;
		}
	}
	if (hToken && hToken != INVALID_HANDLE_VALUE)
	{
		CloseHandle(hToken);
	}
	return fRet;
#elif defined(__unix__) || defined(__APPLE__)
	return geteuid() == 0;
#else
	return false;
#endif
}
