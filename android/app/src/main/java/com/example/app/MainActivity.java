package com.example.app;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.Spinner;
import android.widget.ArrayAdapter;
import android.content.res.AssetManager;
import android.util.Log;
import java.io.*;

public class MainActivity extends Activity
{

    static
    {
        System.loadLibrary("PacketSniffer"); // Load C++ library
    }

    // Native methods
    private native void runNativeLogic(String appDir);
    private native void setConfigPath(String path);
    private native void setCachePath(String path);
    private native void setDemoPcapPath(String path);
    public native String[] getInterfaces();
    public native void startSniffer(String device);
    public native void requestStop();

    private String[] interfaces = new String[0];
    private Spinner spinner;

    @Override
    protected void onCreate(Bundle savedInstanceState)
    {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main); // Connecting XML

        spinner = findViewById(R.id.spinner);
        Button buttonList = findViewById(R.id.buttonList);
        Button buttonStart = findViewById(R.id.buttonStart);
        Button buttonExit = findViewById(R.id.buttonExit);

        // Get application directory (native libraries folder)
        String appDir = getApplicationInfo().nativeLibraryDir;
        // Call into C++ logic
        runNativeLogic(appDir);

        // Copy settings.ini from assets -> internal storage
        File cfgFile = copyAssetConfig("settings.ini");
        
        // Path to the config folder (for "settings.ini" etc.)
        String configDir = (cfgFile != null)
                ? cfgFile.getParentFile().getAbsolutePath()
                : new File(getFilesDir(), "PacketSniffer_Config").getAbsolutePath();
        setConfigPath(configDir);

        // Path to the temp folder (for logs etc.)
        File cacheDir = new File(getCacheDir(), "PacketSniffer_Caches");
        setCachePath(cacheDir.getAbsolutePath());

        // Copy demo pcap files from assets -> internal storage
        File demoDirFile = copyAssetDemoPcaps();

        // Path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
        String demoDir = (demoDirFile != null)
                ? demoDirFile.getAbsolutePath()
                : new File(getCacheDir(), "PacketSniffer_DemoPcaps").getAbsolutePath();
        setDemoPcapPath(demoDir);

        refreshInterfaces();

        buttonList.setOnClickListener(v -> refreshInterfaces());
        buttonStart.setOnClickListener(v -> {
            if (interfaces.length == 0) return;
            int pos = spinner.getSelectedItemPosition();
            String devDisplay = interfaces[pos];
            String devName = devDisplay.split(" ")[0];
            new Thread(() -> startSniffer(devName)).start();
        });
        buttonExit.setOnClickListener(v -> requestStop());
    }

    private File copyAssetConfig(String assetName)
    {
        // Create a folder if it doesn't exist
        File configDir = new File(getFilesDir(), "PacketSniffer_Config");
        if (!configDir.exists() && !configDir.mkdirs())
        {
            Log.e("MainActivity", "Failed to create config folder");
            return null;
        }

        File outFile = new File(configDir, assetName);
        if (outFile.exists())
        {
            return outFile;
        }
        try (InputStream in = getAssets().open(assetName);
             OutputStream out = new FileOutputStream(outFile))
        {
            byte[] buf = new byte[8192];
            int len;
            while ((len = in.read(buf)) > 0)
            {
                out.write(buf, 0, len);
            }
            return outFile;
        }
        catch (IOException e)
        {
            Log.e("MainActivity", "Error copying asset: " + assetName, e);
            return null;
        }
    }

    private File copyAssetDemoPcaps()
    {
        // Create a folder if it doesn't exist
        File demoDir = new File(getCacheDir(), "PacketSniffer_DemoPcaps");
        if (!demoDir.exists() && !demoDir.mkdirs())
        {
            Log.e("MainActivity", "Failed to create demo pcap folder");
            return null;
        }

        AssetManager am = getAssets();
        boolean copiedAny = false;
        try
        {
            String[] files = am.list("demo_pcaps");
            if (files != null)
            {
                for (String name : files)
                {
                    File outFile = new File(demoDir, name);
                    if (!outFile.exists())
                    {
                        try (InputStream in = am.open("demo_pcaps/" + name);
                            OutputStream out = new FileOutputStream(outFile))
                        {
                            byte[] buf = new byte[8192];
                            int len;
                            while ((len = in.read(buf)) > 0)
                            {
                               out.write(buf, 0, len);
                            }
                            copiedAny = true;
                        }
                    }
                }
            }
        }
        catch (IOException e)
        {
            Log.e("MainActivity", "Error copying demo pcaps", e);
            return null;
        }
        return (copiedAny || demoDir.listFiles().length > 0) ? demoDir : null;
    }

    private void refreshInterfaces()
    {
        interfaces = getInterfaces();
        if (interfaces == null)
        {
            interfaces = new String[0];
        }
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_item, interfaces);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinner.setAdapter(adapter);
        if (interfaces.length > 0)
        {
            spinner.setSelection(0);
        }
    }
}