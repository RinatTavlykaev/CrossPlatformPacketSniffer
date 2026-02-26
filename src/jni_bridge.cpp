#include <jni.h>
#include <atomic>
#include <pcap.h>
#include "utf8path.h"
#include "app_paths.h"
#include "packet_sniffer.h"
#include "packet_sniffer_settings.h"

// From app_logic.cpp
extern "C" int runAppLogic(int argc, char* argv[]);
extern "C" void stopPacketSniffer();

// Initializing Utf8Path on Android
extern "C"
JNIEXPORT void JNICALL
Java_com_example_app_MainActivity_runNativeLogic(JNIEnv* env, jobject /*this*/, jstring jpath)
{
	// Convert Java string to UTF-8
	const char* utfChars = env->GetStringUTFChars(jpath, nullptr);
	// Initialize Utf8Path with injected path
	utf8path::Utf8Path::SetExecutablePath(utf8path::Utf8Path(utfChars));
	// Release Java string
	env->ReleaseStringUTFChars(jpath, utfChars);
}

// Set config path
extern "C"
JNIEXPORT void JNICALL
Java_com_example_app_MainActivity_setConfigPath(JNIEnv* env, jobject /*this*/, jstring jpath)
{
	const char* utfChars = env->GetStringUTFChars(jpath, nullptr);
	utf8path::Utf8Path pathDir = utf8path::Utf8Path(utfChars);
	if (!pathDir.IsExists())
	{
		pathDir.CreateDirectories();
	}
	app_paths::AppPaths::SetFilesDir(pathDir);
	env->ReleaseStringUTFChars(jpath, utfChars);
}

// Set cache path
extern "C"
JNIEXPORT void JNICALL
Java_com_example_app_MainActivity_setCachePath(JNIEnv* env, jobject /*this*/, jstring jpath)
{
	const char* utfChars = env->GetStringUTFChars(jpath, nullptr);
	utf8path::Utf8Path pathDir = utf8path::Utf8Path(utfChars);
	if (!pathDir.IsExists())
	{
		pathDir.CreateDirectories();
	}
	app_paths::AppPaths::SetCacheDir(pathDir);
	env->ReleaseStringUTFChars(jpath, utfChars);
}

// Set demo pcap path
extern "C"
JNIEXPORT void JNICALL
Java_com_example_app_MainActivity_setDemoPcapPath(JNIEnv* env, jobject /*this*/, jstring jpath)
{
	const char* utfChars = env->GetStringUTFChars(jpath, nullptr);
	utf8path::Utf8Path pathDir = utf8path::Utf8Path(utfChars);
	if (!pathDir.IsExists())
	{
		pathDir.CreateDirectories();
	}
	app_paths::AppPaths::SetDemoPcapDir(pathDir);
	env->ReleaseStringUTFChars(jpath, utfChars);
}

// List of interfaces for UI
extern "C"
JNIEXPORT jobjectArray JNICALL
Java_com_example_app_MainActivity_getInterfaces(JNIEnv* env, jobject /*this*/)
{
	char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
	pcap_if_t* alldevs = nullptr;

	int count = 1; // start with 1, since demo0 will always be first

	if (pcap_findalldevs(&alldevs, errbuf) != -1 && alldevs)
	{
		for (pcap_if_t* d = alldevs; d; d = d->next)
		{
			++count;
		}
	}

	jclass stringClass = env->FindClass("java/lang/String");
	if (!stringClass)
	{
		if (env->ExceptionCheck())
		{
			env->ExceptionDescribe();
			env->ExceptionClear();
		}
		if (alldevs)
		{
			pcap_freealldevs(alldevs);
		}
		return nullptr;
	}

	jobjectArray result = env->NewObjectArray(count, stringClass, nullptr);

	// Add demo0 first
	std::string demo = packet_sniffer::PacketSniffer::GetDemoInterfaceFull();
	jstring jdemo = env->NewStringUTF(demo.c_str());
	env->SetObjectArrayElement(result, 0, jdemo);
	env->DeleteLocalRef(jdemo);

	int i = 1;
	for (pcap_if_t* d = alldevs; d; d = d->next, ++i)
	{
		const char* name = d->name ? d->name : "";
		const char* desc = d->description ? d->description : "";
		std::string display = name;
		if (desc[0] != '\0')
		{
			display += " - ";
			display += desc;
		}
		jstring jdisplay = env->NewStringUTF(display.c_str());
		env->SetObjectArrayElement(result, i, jdisplay);
		env->DeleteLocalRef(jdisplay);
	}

	if (alldevs)
	{
		pcap_freealldevs(alldevs);
	}
	return result;
}

// Run sniffer on the selected interface (argv-style)
extern "C"
JNIEXPORT void JNICALL
Java_com_example_app_MainActivity_startSniffer(JNIEnv* env, jobject /*this*/, jstring jdev)
{
	const char* dev = env->GetStringUTFChars(jdev, nullptr);

	const char* argv0 = packet_sniffer_settings::to_string(packet_sniffer_settings::Settings::DEVICE_NAME);

	const char* argv_local[] = { argv0, dev };
	runAppLogic(2, const_cast<char**>(argv_local));

	env->ReleaseStringUTFChars(jdev, dev);
}

// Stop (pcap_breakloop)
extern "C"
JNIEXPORT void JNICALL
Java_com_example_app_MainActivity_requestStop(JNIEnv* /*env*/, jobject /*this*/)
{
	stopPacketSniffer();
}