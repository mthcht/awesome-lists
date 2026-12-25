rule Trojan_Win64_Disco_A_2147828447_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.A!MTB"
        threat_id = "2147828447"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {47 33 04 96 41 ff c2 41 8b c0 c1 e8 18 42 88 44 0d e0 41 8b c0 c1 e8 10 42 88 44 0d e1 41 8b c0 c1 e8 08 42 88 44 0d e2 46 88 44 0d e3 41 83 fa 04}  //weight: 20, accuracy: High
        $x_15_2 = {41 8a c2 41 32 c1 02 c0 32 c8 8a c2 32 c1 41 32 c1 41 32 c3 32 c3}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_A_2147828447_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.A!MTB"
        threat_id = "2147828447"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "*[]*main.friendPaginator" ascii //weight: 50
        $x_40_2 = "*main.c2MsgAttachment" ascii //weight: 40
        $x_30_3 = "*main.nativeKeylogger" ascii //weight: 30
        $x_20_4 = "*main.LockscreenConfig" ascii //weight: 20
        $x_10_5 = "*[]main.CreditCard" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_A_2147828447_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.A!MTB"
        threat_id = "2147828447"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "discord\":{\"tokens\":[" ascii //weight: 1
        $x_1_2 = "browser_passwords\":{" ascii //weight: 1
        $x_1_3 = "browser_cookies\":{" ascii //weight: 1
        $x_1_4 = "!deactivate keylog" ascii //weight: 1
        $x_1_5 = "!clipboard clear" ascii //weight: 1
        $x_1_6 = "!record " ascii //weight: 1
        $x_1_7 = "!upload" ascii //weight: 1
        $x_1_8 = "Capturing screen..." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_CM_2147908976_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.CM!MTB"
        threat_id = "2147908976"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {30 4c 05 39 48 03 c7 48 83 f8 07 73 05 8a 4d 38 eb}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_SBB_2147931433_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.SBB!MTB"
        threat_id = "2147931433"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 44 24 20 02 00 00 00 ff 15 df 1b 02 00 48 8b 3d f0 1c 02 00 49 89 c4 8a 03 48 ff c3 4d 89 e9 41 b8 01 00 00 00 48 c7 44 24 20 00 00 00 00 48 89 ea 4c 89 e1 83 f0 aa 88 44 24 4b}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_MX_2147955785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.MX!MTB"
        threat_id = "2147955785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "37"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "C:\\Users\\Jicu\\source\\repos\\externalstealer\\x64\\Release\\externalstealer.pdb" ascii //weight: 30
        $x_1_2 = "discord.com/api/webhooks" ascii //weight: 1
        $x_1_3 = "taskkill /IM" ascii //weight: 1
        $x_5_4 = "YandexBrowser\\User Data\\Default\\Local Storage\\leveldb" ascii //weight: 5
        $x_5_5 = "Brave-Browser\\User Data\\Default\\Local Storage\\leveldb" ascii //weight: 5
        $x_5_6 = "Chrome\\User Data\\Default\\Local Storage\\leveldb" ascii //weight: 5
        $x_5_7 = "Opera" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_5_*) and 2 of ($x_1_*))) or
            ((1 of ($x_30_*) and 2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Disco_MX_2147955785_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.MX!MTB"
        threat_id = "2147955785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b d0 48 8d 8c 24 a0 02 00 00 e8 ?? ?? ?? ?? 48 8b d8 48 8d 94 24 e0 02 00 00 48 8d 8c 24 c0 02 00 00}  //weight: 1, accuracy: Low
        $x_1_2 = "SELECT guid, value_encrypted FROM local_stored_cvc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_SX_2147965024_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.SX!MTB"
        threat_id = "2147965024"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[+] Webcam streaming started" ascii //weight: 10
        $x_10_2 = "[-] Screen streaming" ascii //weight: 10
        $x_5_3 = "RemoteChatWnd" ascii //weight: 5
        $x_1_4 = "JumpscareCls" ascii //weight: 1
        $x_1_5 = "BlankScreenCls" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_GXH_2147965890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.GXH!MTB"
        threat_id = "2147965890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\Vboxguest.syssandboxvirusmalwareGlobalMemoryStatusExGetSystemInfouser32.dllGetSystemMetricsiphlpapi.dllGetAdaptersInfo" ascii //weight: 1
        $x_1_2 = "robloxsteamdiscordfacebookinstagramtwitterx" ascii //weight: 1
        $x_1_3 = "Scredit_cards.txt" ascii //weight: 1
        $x_1_4 = "rust_stealer.pdb" ascii //weight: 1
        $x_1_5 = "src\\discord.rs" ascii //weight: 1
        $x_1_6 = "application/jsonTelegram" ascii //weight: 1
        $x_1_7 = "\\stealth.rs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_MK_2147966106_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.MK!MTB"
        threat_id = "2147966106"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[+] Task started. Elevated payload should run shortly." ascii //weight: 15
        $x_10_2 = "Kuina_Rust_Extractor_Mutex_V2" ascii //weight: 10
        $x_5_3 = "[-] run_uac_bypass: failed to copy" ascii //weight: 5
        $x_3_4 = "Web Datacredit_cards.txtCredit Cards" ascii //weight: 3
        $x_2_5 = "file All_Passwords.txt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_MKA_2147966359_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.MKA!MTB"
        threat_id = "2147966359"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "screen.screenshot_capture" ascii //weight: 10
        $x_5_2 = "Starting keylog monitor" ascii //weight: 5
        $x_3_3 = "request_audio_devices" ascii //weight: 3
        $x_2_4 = "captureLoop: JPEG encoding failed (empty)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_KK_2147968222_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.KK!MTB"
        threat_id = "2147968222"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "{\"name\":\"discord tokens\",\"value\":\"" ascii //weight: 5
        $x_4_2 = "{\"embeds\":[{\"title\":\"loader system log\",\"color\":16776960,\"fields\":[" ascii //weight: 4
        $x_3_3 = "RDTSC Check Failed" ascii //weight: 3
        $x_2_4 = "Suspicious DLL Injected" ascii //weight: 2
        $x_1_5 = "Watchdog:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_LR_2147970612_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.LR!MTB"
        threat_id = "2147970612"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "48"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b7 8c 95 d0 03 00 00 41 03 d3 0f b6 c1 44 01 9c 85 50 08 00 00 8b c1 c1 e8 08 05 00 01 00 00 44 01 9c 85 50 08 00 00 3b d7}  //weight: 20, accuracy: High
        $x_1_2 = "Nyx Injector" ascii //weight: 1
        $x_2_3 = "Nyx Browser Injector" ascii //weight: 2
        $x_3_4 = "Nyx Wallet Inject" ascii //weight: 3
        $x_4_5 = "Exodus Wallet Grabbed" ascii //weight: 4
        $x_5_6 = "Discord/Unvalidated_Tokens.txt" ascii //weight: 5
        $x_6_7 = "Browsers/Passwords.txt" ascii //weight: 6
        $x_7_8 = "Browsers/CreditCards.txt" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_LR_2147970612_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.LR!MTB"
        threat_id = "2147970612"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[-] WinHttpSendRequest failed. Error:" ascii //weight: 1
        $x_2_2 = "[*] Spyware background thread started. Sending screenshots every 15 seconds..." ascii //weight: 2
        $x_3_3 = "[T] Capturing screenshot" ascii //weight: 3
        $x_4_4 = "sent to Discord." ascii //weight: 4
        $x_5_5 = "[-] Upload failed for screenshot" ascii //weight: 5
        $x_6_6 = "] Bhai, code me upar apna Discord Webhook URL daalna mat bhulna" ascii //weight: 6
        $x_7_7 = "KERNEL CHEAT SCREENSHOT SIMULATOR (SPYWARE)" ascii //weight: 7
        $x_8_8 = "[*] The malware thread is now running in the background." ascii //weight: 8
        $x_9_9 = "] ATTENTION: In 5 seconds, this window will hide itself completely (Stealth Mode)." ascii //weight: 9
        $x_10_10 = "] It will look like the program is closed, but it will keep sending screenshots" ascii //weight: 10
        $x_11_11 = "] To stop it later, open Task Manager and kill 'Project1.exe' / 'ScreenCaptureTest.exe'." ascii //weight: 11
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Disco_MKB_2147975351_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.MKB!MTB"
        threat_id = "2147975351"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[*] Spyware background thread started. Sending screenshots every 15 seconds" ascii //weight: 10
        $x_5_2 = "[*] The malware thread is now running in the background." ascii //weight: 5
        $x_3_3 = "] ATTENTION: In 5 seconds, this window will hide itself completely (Stealth Mode)." ascii //weight: 3
        $x_2_4 = "[T] Capturing screenshot" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_AH_2147977036_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.AH!MTB"
        threat_id = "2147977036"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "Discord: Evet" ascii //weight: 40
        $x_30_2 = "CraftRise: Evet" ascii //weight: 30
        $x_20_3 = "SonoYuncu: Evet" ascii //weight: 20
        $x_10_4 = "# isim | numara | son kullanma | tarayici" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_B_2147980030_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco.B!MTB"
        threat_id = "2147980030"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ChickenStealer/1.0" ascii //weight: 10
        $x_20_2 = "ChickenStealer Log File" ascii //weight: 20
        $x_30_3 = "ChickenStealer launched on" ascii //weight: 30
        $x_40_4 = "CHICKEN STEALER REPORT " ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_2147984795_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco!atmn"
        threat_id = "2147984795"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HVNC_TAKEOVER=1" ascii //weight: 3
        $x_3_2 = "agent-hvnc.lock" ascii //weight: 3
        $x_3_3 = "SeedsKeys.txt" ascii //weight: 3
        $x_3_4 = "Telegram/tdata/" ascii //weight: 3
        $x_3_5 = "/CreditCards.txt" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Disco_2147984795_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco!atmn"
        threat_id = "2147984795"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "salagin biri admin perm werdi log gel" ascii //weight: 3
        $x_3_2 = "browser/firefox/cookies.txt" ascii //weight: 3
        $x_2_3 = "https://ptb.discord.com/api/webhooks/" ascii //weight: 2
        $x_2_4 = "sexychecker.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_2147984795_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco!atmn"
        threat_id = "2147984795"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "stage:discord-rich-ok" ascii //weight: 3
        $x_3_2 = "stage:tokens-ok" ascii //weight: 3
        $x_2_3 = "Discord MFA Token" ascii //weight: 2
        $x_3_4 = "schtasks /create /f /sc daily /st 09:00 /tn \"%s_daily\" /tr \"%s\" >nul 2>&1" ascii //weight: 3
        $x_1_5 = "GitHub Server Token" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Disco_2147984795_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco!atmn"
        threat_id = "2147984795"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "collectDiscord,collectTdata,tdataDeepSearch,collectSteam,SyncSteamProfile,collectCookies" ascii //weight: 3
        $x_3_2 = "ARCHANGEL | NEW LOG" ascii //weight: 3
        $x_3_3 = "steam/steam_tokens.txt" ascii //weight: 3
        $x_3_4 = "{\"id\":1,\"method\":\"Network.getAllCookies\",\"params\":{}}" ascii //weight: 3
        $x_3_5 = "app_bound_encrypted_key" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Disco_2147984795_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Disco!atmn"
        threat_id = "2147984795"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Disco"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "RobRun.exe" ascii //weight: 3
        $x_3_2 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 3
        $x_3_3 = " Discord tokens:</b>" ascii //weight: 3
        $x_3_4 = "/Nitty123/sdfgsdkfghd/releases/download/yes/xmrig.exe" wide //weight: 3
        $x_1_5 = "schtasks /create /tn \"MicrosoftEdgeUpdateTaskUser\" /tr \"\\\"" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

