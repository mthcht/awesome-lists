rule Trojan_Win64_Malgent_DSG_2147815604_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent.DSG!MSR"
        threat_id = "2147815604"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "400"
        strings_accuracy = "High"
    strings:
        $x_100_1 = "Software\\Microsoft\\Office\\KMSAuto.dll" wide //weight: 100
        $x_100_2 = "reg add hkcu\\software\\microsoft\\windows\\currentversion\\run" wide //weight: 100
        $x_100_3 = "Windows System Library DLL" wide //weight: 100
        $x_100_4 = "movie.youtoboo.kro.kr" wide //weight: 100
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_MA_2147898645_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent.MA!MTB"
        threat_id = "2147898645"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {c7 fe 3d 2a be 1c 66 81 39 4d 5a 23 bc 19 6f 7f ff 3f 75 47 48 63 41 3c 48 01 c8 81 38 50 45 1c 38 8b 48 18 56 f9 0b 01 74 ed f7 ff bb 09 0d 02}  //weight: 10, accuracy: High
        $x_2_2 = {10 10 84 bc df b5 76 0e 22 0d 10 f8 23 0f 95 c2 0f b6 d2 aa 36 ef b6 ef ff 89 15 90 1f 3d 01 b9 02 2e 83 38 9c 05 b9 c9 e8 dc 57 9a d8 9f cd 6c}  //weight: 2, accuracy: High
        $x_2_3 = {10 10 84 bc df b5 76 0e 22 0d 10 f8 23 0f 95 c2 0f b6 d2 aa 36 bb ed db fe 89 15 90 3f 0a b9 02 2e 83 38 9c 05 b9 c9 e8 fc f6 67 33 db 66 9a 08}  //weight: 2, accuracy: High
        $x_2_4 = {f0 00 2e 02 0b 02 02 27 00 40 7f 00 00 10 00 00 00 d0 c9 00 e0 16 49 01 00 e0 c9 00 00 00 00 40 01 00 00 00 00 10 00 00 00 02}  //weight: 2, accuracy: High
        $x_2_5 = {f0 00 2e 02 0b 02 02 28 00 50 7f 00 00 10 00 00 00 e0 c9 00 60 34 49 01 00 f0 c9 00 00 00 00 40 01 00 00 00 00 10 00 00 00 02}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Malgent_NM_2147900462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent.NM!MTB"
        threat_id = "2147900462"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {e8 6f fc ff ff 8a d8 8b 0d ?? ?? ?? ?? 83 f9 01 0f 84 1d 01 00 00 85 c9 75 4a c7 05 e8 61 05 00 ?? ?? ?? ?? 48 8d 15 a1 f9 02 00 48 8d 0d ?? ?? ?? ?? e8 f1 5a 01}  //weight: 5, accuracy: Low
        $x_1_2 = "sdsdsdsds.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_DE_2147966661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent.DE!MTB"
        threat_id = "2147966661"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f bf c3 99 33 c2 2b c2 8d 4f 01 03 c8 3b c8}  //weight: 1, accuracy: High
        $x_1_2 = {49 0f 44 c9 48 0f b6 01 30 02 48 83 c2 01 48 83 c1 01 4c 39 c2 72 e6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SELECT origin_url,username_value,password_value FROM logins" wide //weight: 3
        $x_3_2 = "SELECT host,name,value FROM moz_cookies" wide //weight: 3
        $x_3_3 = "decrypted_logins.txt" wide //weight: 3
        $x_3_4 = "clipboard.txt" wide //weight: 3
        $x_3_5 = "dump.zip" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "qc2/implant" ascii //weight: 3
        $x_3_2 = "beacon seconds" ascii //weight: 3
        $x_1_3 = "public_key" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/pivot-c2/beacon.go" ascii //weight: 3
        $x_3_2 = "main.selfDestruct" ascii //weight: 3
        $x_3_3 = "main.getUpdates" ascii //weight: 3
        $x_1_4 = "main.sendChunked" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "aether::abe::payload::2026::x0r" ascii //weight: 3
        $x_3_2 = "wallets: extensions start" ascii //weight: 3
        $x_2_3 = "NSS init failed - raw files kept" ascii //weight: 2
        $x_2_4 = "RuntimeBrokerSvc.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "dlrun: bad args (need {name,data[,args]})" ascii //weight: 3
        $x_3_2 = "persist_add: bad args" ascii //weight: 3
        $x_3_3 = "setc2: bad args" ascii //weight: 3
        $x_3_4 = "stream started (in-band)" ascii //weight: 3
        $x_3_5 = "\"kind\":\"creds\",\"out\":" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "http://158.220.82.63:9000/photo.png" wide //weight: 3
        $x_3_2 = "VirtualProtect" wide //weight: 3
        $x_3_3 = "WaitForSingleObject" wide //weight: 3
        $x_3_4 = "dropper.exe" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[c] TdataScanRequest" ascii //weight: 3
        $x_3_2 = "[tdata] not all transferred, skipping delete" ascii //weight: 3
        $x_2_3 = "[c] AUTOMATION AudioScanRequest" ascii //weight: 2
        $x_2_4 = "ExplorerCache.dat" ascii //weight: 2
        $x_2_5 = "[main] persistence reasserted" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\"program\":\"spl-memo\"" ascii //weight: 3
        $x_3_2 = "{\"build_key\":\"%s\",\"hwid\":\"%s\",\"session\":\"%s\",\"pc_name\":\"%s\",\"pc_user\":" ascii //weight: 3
        $x_3_3 = "%s/res/svc.dat" ascii //weight: 3
        $x_3_4 = "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "http://%s/stub.bin?hwid=%s" ascii //weight: 3
        $x_3_2 = "DownloadAndLoadPayload: loading via LoadLibraryW" ascii //weight: 3
        $x_3_3 = "Running in persistence mode, starting payload load..." ascii //weight: 3
        $x_3_4 = "Anti-sandbox passed. RAM: %llu MB" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "VELA_CAPTURE_METHOD" ascii //weight: 3
        $x_3_2 = "[Desktop] Attached to the hidden desktop (created on demand)." ascii //weight: 3
        $x_3_3 = "[Command] No hidden desktop; commands are disabled." ascii //weight: 3
        $x_3_4 = "[SelfDestruct] Uninstall requested by the server." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HarmonyOutdated" ascii //weight: 3
        $x_2_2 = "Metamask2" ascii //weight: 2
        $x_2_3 = "fnnegphlobjdpkhecapkijjdkgcjhkib" ascii //weight: 2
        $x_2_4 = "ejbalbakoplchlghecdalmeeeajnimhm" ascii //weight: 2
        $x_1_5 = "Windows Software Update Service" wide //weight: 1
        $x_1_6 = "WindowsUpdate.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_11
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "powershell -nop -w hidden -c \"gps svchost -ea 0|?{$_.Path -like '*\\Crypto\\RSA\\*'" ascii //weight: 3
        $x_3_2 = "DisplayName -match 'Kaspersky|ESET|Bitdefender' }" ascii //weight: 3
        $x_3_3 = "-DisableRealtimeMonitoring $true -DisableIOAVProtection $true -DisableScriptScanning $true -MAPSReporting 0" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_12
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "block device header file is exists, please rename and backup it and re-run again." wide //weight: 3
        $x_2_2 = "rox.txt" wide //weight: 2
        $x_2_3 = "Error init target key" wide //weight: 2
        $x_1_4 = "SRRemoveRestorePoint" ascii //weight: 1
        $x_2_5 = "Cant clear log channel " wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Malgent_2147983769_13
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Malgent!atmn"
        threat_id = "2147983769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "docs by extension (.kdbx .env .ovpn .rdp .pfx .pem .wallet), <=5 MB each, budget 60 MB" ascii //weight: 3
        $x_3_2 = "enDll: stale -> rewrite" ascii //weight: 3
        $x_3_3 = "SELECT password_value FROM logins WHERE length(password_value)>40 LIMIT 8" ascii //weight: 3
        $x_3_4 = "UpdateServ9f1ef8" wide //weight: 3
        $x_3_5 = "SysTraybeab0c" wide //weight: 3
        $x_1_6 = "grab/0.1" wide //weight: 1
        $x_1_7 = "grab_dll.dll" wide //weight: 1
        $x_1_8 = "\\WireGuard\\Configurations" wide //weight: 1
        $x_1_9 = "Ethereum\\keystore" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

