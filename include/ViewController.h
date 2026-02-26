#import <UIKit/UIKit.h>

#ifdef __cplusplus
extern "C" {
#endif
	int runAppLogic(int argc, char* argv[]);
	void stopPacketSniffer();
	void InitUtf8Path();
	void SetConfigPath();
	void SetCachePath();
	void CopySettingsFile();
	NSArray<NSString*>* getInterfaces();
#ifdef __cplusplus
}
#endif

@interface ViewController : UIViewController <UIPickerViewDataSource, UIPickerViewDelegate>

@property (nonatomic, strong) NSArray<NSString*>* interfaces;
@property (nonatomic, strong) UIPickerView* picker;

-(void)viewDidLoad;
-(void)listTapped;
-(void)startTapped;
-(void)exitTapped;

@end