rule Trojan_Win64_Vimditator_SS_2147959955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vimditator.SS!MTB"
        threat_id = "2147959955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vimditator"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.InstallPersistence" ascii //weight: 1
        $x_1_2 = "main.RemovePersistence" ascii //weight: 1
        $x_1_3 = "main.NewResilientExecutor" ascii //weight: 1
        $x_1_4 = "main.(*TaskExecutor).executePersistence" ascii //weight: 1
        $x_1_5 = "syscall.(*LazyDLL).NewProc" ascii //weight: 1
        $x_1_6 = "main.pkcs7Pad" ascii //weight: 1
        $x_1_7 = "main.(*TaskExecutor).executeCleanup" ascii //weight: 1
        $x_1_8 = "main.NewTaskExecutor" ascii //weight: 1
        $x_1_9 = "main.(*ResilientExecutor).GetCurrentURL" ascii //weight: 1
        $x_1_10 = "main.(*TaskExecutor).executeShell" ascii //weight: 1
        $x_1_11 = "main.(*ConnectionManager).GetSleepDuration" ascii //weight: 1
        $x_1_12 = "main.deriveKey" ascii //weight: 1
        $x_1_13 = "main.getC2URL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vimditator_PGVD_2147962587_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vimditator.PGVD!MTB"
        threat_id = "2147962587"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vimditator"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 85 ff 74 ab 40 30 2c 38 69 ed ?? ?? ?? ?? 81 c5 ?? ?? ?? ?? 48 ff c7 eb}  //weight: 3, accuracy: Low
        $x_2_2 = {9e 91 71 34 61 ae 74 5e da 98 d3 8a 09 f0 11 36 e9 46 cb fb e9 14 46 e6 3a bb 39 d4 cc a9 22 e7 c4 e0 49 2f b4 0e 8b e8 52 30 4e 14 41 ed 95 6c bd f1 2c a7 ab}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vimditator_NZA_2147975388_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vimditator.NZA!MTB"
        threat_id = "2147975388"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vimditator"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "MicrosoftEdgeUpdate.pdb" ascii //weight: 1
        $x_1_2 = "IUdm3dm2pcoVbarAUdahPa24" ascii //weight: 1
        $x_1_3 = "PHmolmilmblxloglnktKMKKinHPhaGydBCo" ascii //weight: 1
        $x_1_4 = "8_A_H_L_N_/_Q_V_W_Y_a_m_s_w_" ascii //weight: 1
        $x_1_5 = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" ascii //weight: 1
        $x_1_6 = "DisableRealtimeMonitoringREG_DWORD1DisableOnAccessProtectionDisableBehaviorMonitoringDisableAntiSpyware" ascii //weight: 1
        $x_1_7 = "taskkill /F /IM" ascii //weight: 1
        $x_2_8 = "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run/vMicrosoftEdgeUpdateBackground/" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vimditator_LR_2147978726_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vimditator.LR!MTB"
        threat_id = "2147978726"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vimditator"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "33"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cookies          - steal browser cookies" ascii //weight: 1
        $x_2_2 = "keylog start|stop|dump - keylogger" ascii //weight: 2
        $x_4_3 = "location         - IP-based geolocation" ascii //weight: 4
        $x_5_4 = "powershell <cmd> - run powershell command" ascii //weight: 5
        $x_6_5 = "[keylog nie dziala]" ascii //weight: 6
        $x_7_6 = "[keylog juz dziala]" ascii //weight: 7
        $x_8_7 = "[error: nie mozna utworzyc watku]" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vimditator_KK_2147979924_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vimditator.KK!MTB"
        threat_id = "2147979924"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vimditator"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 0c 02 41 83 f1 5c 44 88 0c 01 48 83 c0 01 49 39 c2}  //weight: 20, accuracy: High
        $x_10_2 = {48 83 ea 01 49 89 d0 41 83 e0 1f 47 0f b6 04 02 44 32 04 11 41 31 c0 44 88 04 11 44 8d 0c 40 42 8d 44 88 07 41 31 c0 48 89 d0 48 c1 e8 03 83 e0 3f 44 31 c0 48 85 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vimditator_NM_2147983652_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vimditator.NM!MTB"
        threat_id = "2147983652"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vimditator"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {b0 01 48 8d 51 06 33 c9 49 89 d0 4c 0f b6 c9 4c 0f b6 d0 45 03 ca 41 83 e1 03 45 8b c9 4d 0f b6 10 45 88 54 29 2c 80 c1 01 49 83 c0 01 80 f9 04 75 d9}  //weight: 2, accuracy: High
        $x_2_2 = {48 8d 4d 2c 49 89 d0 4c 0f b6 11 45 88 10 49 83 c0 01 48 83 c1 01 41 80 e9 01 45 84 c9}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

