rule TrojanDownloader_Win64_Zusy_RPA_2147928955_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.RPA!MTB"
        threat_id = "2147928955"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "56"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "GET /livi.bin" ascii //weight: 10
        $x_10_2 = "4Vx and Set" ascii //weight: 10
        $x_10_3 = "[+] Algo %d Botes" ascii //weight: 10
        $x_10_4 = "[+] Nanai" ascii //weight: 10
        $x_10_5 = {5c 44 61 74 61 5c 53 6f 6c 75 74 69 6f 6e 73 5c [0-48] 2e 70 64 62}  //weight: 10, accuracy: Low
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
        $x_1_7 = "ResumeThread" ascii //weight: 1
        $x_1_8 = "OpenProcess" ascii //weight: 1
        $x_1_9 = "CreateRemoteThread" ascii //weight: 1
        $x_1_10 = "WS2_32.dll" ascii //weight: 1
        $x_1_11 = "Microsoft Corporation. All rights reserved." wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_RPB_2147928968_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.RPB!MTB"
        threat_id = "2147928968"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "76"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {47 45 54 20 2f ?? ?? ?? ?? 2e 62 69 6e}  //weight: 10, accuracy: Low
        $x_10_2 = "4Vx and Set" ascii //weight: 10
        $x_10_3 = "[+] Connect to %s:%s" ascii //weight: 10
        $x_10_4 = "[+] Sent %ld Bytes" ascii //weight: 10
        $x_10_5 = "[+] Received %d Bytes" ascii //weight: 10
        $x_10_6 = "[+] Connection closed" ascii //weight: 10
        $x_10_7 = {5c 44 61 74 61 5c 53 6f 6c 75 74 69 6f 6e 73 5c [0-48] 2e 70 64 62}  //weight: 10, accuracy: Low
        $x_1_8 = "WriteProcessMemory" ascii //weight: 1
        $x_1_9 = "ResumeThread" ascii //weight: 1
        $x_1_10 = "OpenProcess" ascii //weight: 1
        $x_1_11 = "CreateRemoteThread" ascii //weight: 1
        $x_1_12 = "WS2_32.dll" ascii //weight: 1
        $x_1_13 = "Microsoft Corporation. All rights reserved." wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_AUZ_2147952322_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.AUZ!MTB"
        threat_id = "2147952322"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8b c8 48 8d 15 87 36 01 00 48 8b d8 ff 15 ?? ?? ?? ?? 48 8d 15 67 36 01 00 48 8b cb 48 89 05 25 00 02 00 ff 15}  //weight: 3, accuracy: Low
        $x_2_2 = "195.66.27.77" ascii //weight: 2
        $x_1_3 = "84.21.189.158" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_AHB_2147965875_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.AHB!MTB"
        threat_id = "2147965875"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[*] Killing Processes and Deleting Files.." ascii //weight: 30
        $x_10_2 = "i05 exist. Sleeping 5s then exiting..." ascii //weight: 10
        $x_20_3 = "[+] Downloaded encrypted JSON (%lu bytes)" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_KKA_2147973753_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.KKA!MTB"
        threat_id = "2147973753"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "powershell -WindowStyle Hidden -Command \"$WshShell = New-Object -ComObject WScript.Shell" ascii //weight: 4
        $x_3_2 = "powershell -WindowStyle Hidden -Command \"Add-MpPreference -ExclusionPath '%s' -ErrorAction SilentlyContinue\"" ascii //weight: 3
        $x_2_3 = "schtasks /create /tn \"%s\" /tr \"%s\\%s\" /sc hourly /mo 1 /f" ascii //weight: 2
        $x_1_4 = "%s\\WindowsHelper.lnk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_SXA_2147975234_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.SXA!MTB"
        threat_id = "2147975234"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 89 85 80 00 00 00 48 8b 85 80 00 00 00 48 89 85 e8 00 00 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 85 80 00 00 00 48 8b 85 80 00 00 00 48 89 85 f0 00 00 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 85 80 00 00 00 48 8b 85 80 00 00 00 48 89 85 f8 00 00 00 48 b8}  //weight: 15, accuracy: Low
        $x_10_2 = {33 d2 b9 e9 fd 00 00 ff 15 ?? ?? ?? ?? 48 8d 55 60 48 83 7d 78 07 48 0f 47 55 60 4c 89 64 24 20 45 33 c9 4c 8b c3 33 c9 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_KK_2147977038_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.KK!MTB"
        threat_id = "2147977038"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {83 f2 37 88 54 05 00 48 83 c0 01 48 83 f8 1c}  //weight: 20, accuracy: High
        $x_10_2 = "\" -fsSL -o \"" ascii //weight: 10
        $x_5_3 = "%s\\ms%lu.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_KK_2147977038_1
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.KK!MTB"
        threat_id = "2147977038"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8d 05 63 0f 00 00 49 89 c3 48 8d 05 bc 0d 00 00 49 89 c2 4c 89 d1 4c 89 da}  //weight: 20, accuracy: High
        $x_10_2 = "powershell.exe -WindowStyle Hidden -Command \"& { iwr -Uri '%s' -OutFile $env:TEMP\\%s; Start-Process $env:TEMP\\%s -WindowStyle Hidden }\"" ascii //weight: 10
        $x_5_3 = "REPLACE_ME_URL" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_B_2147978648_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.B!MTB"
        threat_id = "2147978648"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 8a 14 2c 48 89 f1 44 31 ea 0f be d2 e8 ?? ?? ?? ?? 48 ff c5 48 39 fd 72}  //weight: 30, accuracy: Low
        $x_20_2 = "%s\\Ghosted" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_C_2147978859_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.C!MTB"
        threat_id = "2147978859"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {0f b7 c2 6b c8 0d b8 ?? ?? 00 00 66 2b c8 66 43 33 0c 02 66 41 89 08 48 ff c2 4d 8d 40 02 48 83 fa 24}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_MK_2147982678_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.MK!MTB"
        threat_id = "2147982678"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {89 c2 83 c0 08 4c 8b 84 14 50 02 00 00 39 c8 4c 89 44 15 00}  //weight: 15, accuracy: High
        $x_20_2 = {48 8b 84 24 60 03 00 00 48 8d 7b 03 c6 04 18 00 4c 8b a4 24 60 03 00 00 48 89 9c 24 68 03 00 00 49 39 ec}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Zusy_MK_2147982678_1
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Zusy.MK!MTB"
        threat_id = "2147982678"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 f0 83 e0 05 89 f1 83 e1 02 89 f2 83 ca 02 0f af d1 83 f1 02 0f af c8 89 f0 83 f0 1f 01 d0 01 c8 32 84 34 f0 05 00 00 04 c2 88 84 34 f0 05 00 00 48 ff c6 48 83 fe 05}  //weight: 20, accuracy: High
        $x_15_2 = {0f b6 0e 8d 90 8a ff ba f2 09 ca f7 d2 44 8d 80 8a 00 00 00 41 21 c8 41 09 d0 44 89 c1 81 f1 ea 00 00 00 41 83 e0 15 45 01 c0 41 29 c8 44 88 06 48 ff c8 48 ff c6}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

