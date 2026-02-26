#import <Foundation/Foundation.h>
#import <atomic>
#import <pcap.h>
#import "utf8path.h"
#import "app_paths.h"
#import "packet_sniffer.h"

// Initializing Utf8Path on iOS
extern "C" void InitUtf8Path()
{
    // Get the executable path from the app bundle
    NSString* exePath = [[NSBundle mainBundle] executablePath];
    // Pass it to C++ Utf8Path
    utf8path::Utf8Path::SetExecutablePath(utf8path::Utf8Path([exePath UTF8String]));
}

// Set config path
extern "C" void SetConfigPath()
{
    NSArray *docPaths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *documentsDir = [docPaths firstObject];
	NSString *configDir = [documentsDir stringByAppendingPathComponent:@"PacketSniffer_Config"];
	utf8path::Utf8Path pathDir = utf8path::Utf8Path([configDir UTF8String]);
	if (!pathDir.IsExists())
	{
		pathDir.CreateDirectories();
	}
	app_paths::AppPaths::SetFilesDir(pathDir);
}

// Set cache path
extern "C" void SetCachePath()
{
    NSArray *cachePaths = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString *cacheDir = [cachePaths firstObject];
	NSString *tempDir = [cacheDir stringByAppendingPathComponent:@"PacketSniffer_Caches"];
	utf8path::Utf8Path pathDir = utf8path::Utf8Path([tempDir UTF8String]);
	if (!pathDir.IsExists())
	{
		pathDir.CreateDirectories();
	}
	app_paths::AppPaths::SetCacheDir(pathDir);
}

// Set demo pcap path
extern "C" void SetDemoPcapPath()
{
    NSString* bundlePath = [[NSBundle mainBundle] resourcePath];
    NSString* fullPath = [bundlePath stringByAppendingPathComponent:@"demo_pcaps"];
	app_paths::AppPaths::SetDemoPcapDir(utf8path::Utf8Path([fullPath UTF8String]));
}

// Copy settings.ini from Resources/config
extern "C" void CopySettingsFile()
{
    NSArray *docPaths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *documentsDir = [docPaths firstObject];

	NSString *configDir = [documentsDir stringByAppendingPathComponent:@"PacketSniffer_Config"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:configDir])
    {
        NSError *error = nil;
        [[NSFileManager defaultManager] createDirectoryAtPath:configDir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:&error];
        if (error)
        {
            NSLog(@"Error creating directory: %@", error.localizedDescription);
        }
    }

    NSString *configPath = [configDir stringByAppendingPathComponent:@"settings.ini"];

    if (![[NSFileManager defaultManager] fileExistsAtPath:configPath])
    {
		NSString *bundlePath = [[NSBundle mainBundle] pathForResource:@"settings" 
                                                               ofType:@"ini" 
                                                          inDirectory:@"config"];
        if (bundlePath)
        {
            NSError *copyError = nil;
            [[NSFileManager defaultManager] copyItemAtPath:bundlePath
                                                    toPath:configPath
                                                     error:&copyError];
            if (copyError)
            {
                NSLog(@"Error copying settings.ini: %@", copyError.localizedDescription);
            }
        }
        else
        {
            NSLog(@"settings.ini not found in bundle (Resources/config/settings.ini)");
        }
    }
}

// List of interfaces for UI
extern "C" NSArray<NSString*>* getInterfaces()
{
    NSMutableArray<NSString*>* arr = [NSMutableArray array];

    std::string demo = packet_sniffer::PacketSniffer::GetDemoInterfaceFull();
    [arr addObject:[NSString stringWithUTF8String:demo.c_str()]];

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_if_t* alldevs = nullptr;

    if (pcap_findalldevs(&alldevs, errbuf) == -1 || !alldevs)
    {
        NSLog(@"pcap_findalldevs failed: %s", errbuf);
        return arr;
    }

    for (pcap_if_t* d = alldevs; d; d = d->next)
    {
        if (d->name)
        {
            NSString* name = [NSString stringWithUTF8String:d->name];
            NSString* desc = d->description ? [NSString stringWithUTF8String:d->description] : @"";
            NSString* display = desc.length > 0
                ? [NSString stringWithFormat:@"%@ - %@", name, desc]
                : name;
            [arr addObject:display];
        }
    }

    pcap_freealldevs(alldevs);
    return arr;
}

// stopPacketSniffer is implemented in app_logic.cpp
extern "C" void stopPacketSniffer();
// runAppLogic is implemented in app_logic.cpp
extern "C" int runAppLogic(int argc, char* argv[]);