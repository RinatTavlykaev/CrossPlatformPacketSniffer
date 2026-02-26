#import "ViewController.h"
#import "packet_sniffer_settings.h"

@implementation ViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"PacketSniffer";
    self.view.backgroundColor = [UIColor systemBackgroundColor];

    // Initializing Utf8Path
    InitUtf8Path();

	// Set config path
	SetConfigPath();

	// Set cache path
	SetCachePath();

	// Path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
	SetDemoPcapPath();

	// Copy settings.ini from Resources/config
	CopySettingsFile();

    UIButton *listBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [listBtn setTitle:@"List of interfaces" forState:UIControlStateNormal];
    listBtn.frame = CGRectMake(40, 80, self.view.bounds.size.width - 80, 50);
    [listBtn addTarget:self action:@selector(listTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:listBtn];

    self.picker = [[UIPickerView alloc] initWithFrame:CGRectMake(40, 140, self.view.bounds.size.width - 80, 160)];
    self.picker.dataSource = self;
    self.picker.delegate = self;
    [self.view addSubview:self.picker];

    UIButton *startBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [startBtn setTitle:@"Start" forState:UIControlStateNormal];
    startBtn.frame = CGRectMake(40, 320, self.view.bounds.size.width - 80, 50);
    [startBtn addTarget:self action:@selector(startTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:startBtn];

    UIButton *exitBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [exitBtn setTitle:@"Exit" forState:UIControlStateNormal];
    exitBtn.frame = CGRectMake(40, 380, self.view.bounds.size.width - 80, 50);
    [exitBtn addTarget:self action:@selector(exitTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:exitBtn];

    [self listTapped];
}

- (void)listTapped
{
    self.interfaces = getInterfaces();
    [self.picker reloadAllComponents];
    if (self.interfaces.count > 0)
    {
        [self.picker selectRow:0 inComponent:0 animated:NO];
    }
}

- (void)startTapped
{
    if (self.interfaces.count == 0) return;
    NSInteger row = [self.picker selectedRowInComponent:0];
    NSString* devDisplay = self.interfaces[row];

    NSString* devName = [[devDisplay componentsSeparatedByString:@" "] firstObject];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        const char* argv0 = packet_sniffer_settings::to_string(packet_sniffer_settings::Settings::DEVICE_NAME);
        const char* dev_cstr = [devName UTF8String];
        char* argv_local[] = { const_cast<char*>(argv0), const_cast<char*>(dev_cstr) };
        runAppLogic(2, argv_local);

        dispatch_async(dispatch_get_main_queue(), ^{
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Ready"
                                                                           message:@"PacketSniffer stopped."
                                                                    preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
            [self presentViewController:alert animated:YES completion:nil];
        });
    });
}

- (void)exitTapped
{
    stopPacketSniffer();
}

#pragma mark - UIPickerViewDataSource / Delegate

- (NSInteger)numberOfComponentsInPickerView:(UIPickerView*)pickerView { return 1; }
- (NSInteger)pickerView:(UIPickerView*)pickerView numberOfRowsInComponent:(NSInteger)component { return self.interfaces.count; }
- (NSString*)pickerView:(UIPickerView*)pickerView titleForRow:(NSInteger)row forComponent:(NSInteger)component { return self.interfaces[row]; }

@end