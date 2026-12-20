rule Trojan_Win64_InfoStealer_NI_2147923389_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.NI!MTB"
        threat_id = "2147923389"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8d 15 ea 19 04 00 48 89 0c 24 44 0f 11 7c 24 08 48 89 54 24 18 48 89 44 24 20 44 0f 11 7c 24 28 e8 ?? ?? ?? ?? 45 0f 57 ff 4c 8b 35 00 50 9d 00}  //weight: 3, accuracy: Low
        $x_1_2 = "portgetaddrinfowtransmitfile" ascii //weight: 1
        $x_1_3 = "BitappCoin" ascii //weight: 1
        $x_1_4 = "masterkey_db" ascii //weight: 1
        $x_1_5 = "Fromicmpigmpftpspop3smtpdial" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_AMTB_2147934012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer!AMTB"
        threat_id = "2147934012"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "COMPlus_ETWEnabled" ascii //weight: 1
        $x_1_2 = "EtwEventWriteFull" ascii //weight: 1
        $x_1_3 = "amsi.dll" ascii //weight: 1
        $x_1_4 = "AmsiScanBuffer" ascii //weight: 1
        $x_1_5 = "cmd.exe /c wevtutil cl System && wevtutil cl Security && wevtutil cl Application" ascii //weight: 1
        $x_1_6 = "net user RemoteHelp P@ssw0rd123 /add" ascii //weight: 1
        $x_1_7 = "net localgroup Administrators RemoteHelp /add" ascii //weight: 1
        $x_1_8 = "netsh wlan export profile key=clear folder=" ascii //weight: 1
        $x_1_9 = "wc_temp.bmp" ascii //weight: 1
        $x_1_10 = "Webcam capture" ascii //weight: 1
        $x_1_11 = "/screenshot" ascii //weight: 1
        $x_1_12 = "/clipboard" ascii //weight: 1
        $x_1_13 = "/keylog" ascii //weight: 1
        $x_1_14 = "/steal_passwords" ascii //weight: 1
        $x_1_15 = "/steal_all" ascii //weight: 1
        $x_1_16 = "/download_exec" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_EM_2147955891_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.EM!MTB"
        threat_id = "2147955891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {50 45 00 00 64 86 0f 00 2c 91 4f 66 00 00 00 00 00 00 00 00 f0 00 22 00 0b 02 0e 00 00 4c a5 08}  //weight: 3, accuracy: High
        $x_3_2 = "electron.exe.pdb" ascii //weight: 3
        $x_3_3 = "PDF Editor" ascii //weight: 3
        $x_1_4 = {56 00 65 00 72 00 73 00 69 00 6f 00 6e 00 00 00 00 00 31 00 2e 00 30 00 2e 00 38}  //weight: 1, accuracy: High
        $x_1_5 = {56 00 65 00 72 00 73 00 69 00 6f 00 6e 00 00 00 00 00 31 00 2e 00 30 00 2e 00 32}  //weight: 1, accuracy: High
        $x_1_6 = {56 00 65 00 72 00 73 00 69 00 6f 00 6e 00 00 00 00 00 31 00 2e 00 30 00 2e 00 33}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_InfoStealer_PAA_2147960281_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAA!MTB"
        threat_id = "2147960281"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {49 83 f9 04 74 2b 45 31 d2 49 83 fa 40 74 11 46 8a 1c 12 47 32 1c 10 46 88 1c 11 49 ff c2 eb e9 49 ff c1 49 83 c0 40 48 83 c2 40 48 83 c1 40 eb cf}  //weight: 2, accuracy: High
        $x_3_2 = {74 10 8a 8c 04 b0 00 00 00 41 30 0c 04 48 ff c0 eb eb}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_P_2147963568_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.P!MTB"
        threat_id = "2147963568"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AmsiBypass..." wide //weight: 1
        $x_1_2 = "DisableETW..." wide //weight: 1
        $x_1_3 = "CallStackSpoof::Initialize..." wide //weight: 1
        $x_1_4 = "SleepObfuscation::Initialize..." wide //weight: 1
        $x_1_5 = "NtdllUnhook::RestoreNtdll..." wide //weight: 1
        $x_1_6 = "Metamorphic::MorphTextSection..." wide //weight: 1
        $x_1_7 = "polymorphic_init..." wide //weight: 1
        $x_1_8 = "[SANDBOX] VM/sandbox detected" wide //weight: 1
        $x_1_9 = "[T] wallets done" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAB_2147966176_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAB!MTB"
        threat_id = "2147966176"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[A2] Done collecting," ascii //weight: 1
        $x_1_2 = "\\Exodus\\exodus.wallet" ascii //weight: 1
        $x_1_3 = "\\Coinomi\\Coinomi\\wallets" ascii //weight: 1
        $x_1_4 = "\\Microsoft\\Edge\\User Data" ascii //weight: 1
        $x_1_5 = "\\BitPay\\Local Storage\\leveldb" ascii //weight: 1
        $x_1_6 = "\\Google\\Chrome\\User Data" ascii //weight: 1
        $x_1_7 = "Waterfox\\ProfilesThunderbird\\Profileslogins.jsonkey4.dbkey3.dbcookies.sqliteformhistory.sqliteplaces.sqlite" ascii //weight: 1
        $x_1_8 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
        $x_1_9 = "Cookies-walSELECT host_key, name, encrypted_value, path, expires_utc, is_secure, is_httponly FROM cookies" ascii //weight: 1
        $x_1_10 = "once_lock.rs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAC_2147966715_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAC!MTB"
        threat_id = "2147966715"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {31 d2 f7 f7 8d 42 01 41 0f b6 04 04 41 30 04 08 48 83 c1 01 44 39 c9 89 c8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAD_2147966716_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAD!MTB"
        threat_id = "2147966716"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {3b 4c 24 78 89 c8 73 14 31 d2 f7 f6 8d 42 01 8a 04 03 41 30 44 0d 00 48 ff c1 eb e4}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAE_2147967248_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAE!MTB"
        threat_id = "2147967248"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {31 d2 41 f7 f1 8d 42 06 41 0f b6 44 05 00 30 04 0f 48 83 c1 01 39 d9 89 c8 72 e5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAF_2147967249_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAF!MTB"
        threat_id = "2147967249"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 39 d0 73 18 4c 8d 41 01 48 ff c0 8a 09 30 48 ff 4d 39 f8 4c 89 c1 49 0f 43 ca eb e3}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAG_2147968499_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAG!MTB"
        threat_id = "2147968499"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 89 d0 83 e0 1f 0f b6 84 04 c0 00 00 00 43 32 04 11 43 88 04 13 49 83 c2 01 4d 39 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAH_2147968879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAH!MTB"
        threat_id = "2147968879"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {8b 84 24 80 00 00 00 ff c0 48 98 48 8b 4c 24 70 0f b6 04 01 0f b6 4c 24 60 33 c1 48 63 8c 24 80 00 00 00 88 84 0c 0c 02}  //weight: 3, accuracy: High
        $x_2_2 = {42 4a 42 ea 6a 42 62 b0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_AAB_2147973532_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.AAB!AMTB"
        threat_id = "2147973532"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\GhostlyHollowingCrypter-main\\GhostlyHollowingCrypter\\GHStub\\x64\\Release\\GHStub.pdb" ascii //weight: 10
        $x_10_2 = "\\SheepCrypter-main\\SheepCrypter-main\\SheepStub\\x64\\Release\\SheepStub.pdb" ascii //weight: 10
        $x_10_3 = "\\PCZONE.GE\\source\\repos\\Stub\\x64\\Release\\Stub.pdb" ascii //weight: 10
        $x_1_4 = "SECRET" ascii //weight: 1
        $x_1_5 = "Bytes after decryption:" ascii //weight: 1
        $x_1_6 = "%sdecrypted_%d.exe" ascii //weight: 1
        $x_1_7 = "Recovered Key:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 4 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_InfoStealer_PAI_2147977554_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAI!MTB"
        threat_id = "2147977554"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "MicrosoftEdgeUpdateService" ascii //weight: 1
        $x_1_2 = "Software\\Classes\\CLSID\\{603D3800-BD81-11d0-A3A5-00C04FD706EC}\\InprocServer32" ascii //weight: 1
        $x_1_3 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
        $x_1_4 = "[+] EdgeDatabase could be copied" ascii //weight: 1
        $x_1_5 = "SAM\\SAM\\Domains\\Account\\Users" ascii //weight: 1
        $x_1_6 = "Elevation:Administrator!new:" ascii //weight: 1
        $x_1_7 = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" ascii //weight: 1
        $x_1_8 = "To continue, enter an admin user name and password." ascii //weight: 1
        $x_1_9 = "vupdates.org/mw/tools/o365/o365.exe" ascii //weight: 1
        $x_1_10 = "CreateProcessA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_AA_2147977627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.AA!MTB"
        threat_id = "2147977627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {41 00 ca 41 80 c2 ?? 41 30 ca 41 28 ca 44 38 d0 75}  //weight: 11, accuracy: Low
        $x_9_2 = {46 0f b6 04 16 44 01 de 40 80 e6 ?? 42 88 b4 04 ?? ?? ?? ?? 48 8b ac 24 ?? ?? ?? ?? 48 0f af e9 49 0f af e9 48 31 c5 48 89 d6 48 39 d5 75}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_AA_2147977627_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.AA!MTB"
        threat_id = "2147977627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {42 0f b6 0c 0a 49 ff c1 48 33 c1 49 0f af c2 4d 3b c8 72}  //weight: 4, accuracy: High
        $x_10_2 = "[a-zA-Z0-9_-]{24,26}\\.[a-zA-Z0-9_-]{6}\\.[a-zA-Z0-9_-]{27,38}" ascii //weight: 10
        $x_5_3 = "\"encrypted_key\":}" ascii //weight: 5
        $x_6_4 = "deeepseek discord v3.pdb" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_AA_2147977627_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.AA!MTB"
        threat_id = "2147977627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {4d 8b 1c 0a 4c 33 d8 44 8b 05 ?? ?? ?? ?? 65 48 8b 34 25 ?? ?? ?? ?? 4e 8b 04 c6 4f 89 9c 10 ?? ?? ?? ?? 4c 01 c8 ff c2 49 83 ea}  //weight: 15, accuracy: Low
        $x_5_2 = "zKKkJ18KVfP2d7LXKRWrQjYd14qpWzAPPoqJvEkaHCytbQO2rRxvnFeOuhMqC8bH3hNyCVBmBFdL5jsWWTOXCF1hk9jL" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAJ_2147980084_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAJ!MTB"
        threat_id = "2147980084"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/sendDocument" ascii //weight: 1
        $x_1_2 = "wallet" ascii //weight: 1
        $x_1_3 = ".openai" ascii //weight: 1
        $x_1_4 = "\"app_bound_encrypted_key\"" ascii //weight: 1
        $x_1_5 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
        $x_1_6 = "ChickenStealer/1.0" ascii //weight: 1
        $x_1_7 = "Information.txt" ascii //weight: 1
        $x_1_8 = "SELECT host_key, is_secure, path, expires_utc, name, encrypted_value FROM cookies" ascii //weight: 1
        $x_1_9 = "SELECT url, title, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 2000" ascii //weight: 1
        $x_1_10 = "SteamToken.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PA_2147980705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PA!MTB"
        threat_id = "2147980705"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "ROOT\\SecurityCenter2" ascii //weight: 1
        $x_1_2 = "SELECT displayName FROM AntiVirusProduct" ascii //weight: 1
        $x_1_3 = "app_bound_encrypted_key" ascii //weight: 1
        $x_1_4 = "\\Google\\Chrome\\User Data" ascii //weight: 1
        $x_1_5 = "\\Microsoft\\Edge\\User Data" ascii //weight: 1
        $x_1_6 = "\\BraveSoftware\\Brave-Browser\\User Data" ascii //weight: 1
        $x_1_7 = "\\Vivaldi\\User Data" ascii //weight: 1
        $x_1_8 = "\\Chromium\\User Data" ascii //weight: 1
        $x_1_9 = "\\Yandex\\YandexBrowser\\User Data" ascii //weight: 1
        $x_1_10 = "\\CentBrowser\\User Data" ascii //weight: 1
        $x_1_11 = "\\Iridium\\User Data" ascii //weight: 1
        $x_1_12 = "\\CocCoc\\Browser\\User Data" ascii //weight: 1
        $x_1_13 = "\\Torch\\User Data" ascii //weight: 1
        $x_1_14 = "\\Comodo\\Dragon\\User Data" ascii //weight: 1
        $x_1_15 = "\\Epic Privacy Browser\\User Data" ascii //weight: 1
        $x_1_16 = "\\Slimjet\\User Data" ascii //weight: 1
        $x_1_17 = "\\URBrowser\\User Data" ascii //weight: 1
        $x_1_18 = "\\7Star\\7Star\\User Data" ascii //weight: 1
        $x_1_19 = "\\Amigo\\User Data" ascii //weight: 1
        $x_1_20 = "\\Sputnik\\Sputnik\\User Data" ascii //weight: 1
        $x_1_21 = {3d 00 5b 00 49 00 4f 00 2e 00 43 00 6f 00 6d 00 70 00 72 00 65 00 73 00 73 00 69 00 6f 00 6e 00 2e 00 47 00 5a 00 69 00 70 00 53 00 74 00 72 00 65 00 61 00 6d 00 5d 00 3a 00 3a 00 6e 00 65 00 77 00 28 00 24 00 [0-25] 2c 00 5b 00 49 00 4f 00 2e 00 43 00 6f 00 6d 00 70 00 72 00 65 00 73 00 73 00 69 00 6f 00 6e 00 2e 00 43 00 6f 00 6d 00 70 00 72 00 65 00 73 00 73 00 69 00 6f 00 6e 00 4d 00 6f 00 64 00 65 00 5d 00 3a 00 3a 00 44 00 65 00 63 00 6f 00 6d 00 70 00 72 00 65 00 73 00 73 00 29 00}  //weight: 1, accuracy: Low
        $x_1_22 = {3d 5b 49 4f 2e 43 6f 6d 70 72 65 73 73 69 6f 6e 2e 47 5a 69 70 53 74 72 65 61 6d 5d 3a 3a 6e 65 77 28 24 [0-25] 2c 5b 49 4f 2e 43 6f 6d 70 72 65 73 73 69 6f 6e 2e 43 6f 6d 70 72 65 73 73 69 6f 6e 4d 6f 64 65 5d 3a 3a 44 65 63 6f 6d 70 72 65 73 73 29}  //weight: 1, accuracy: Low
        $x_1_23 = "%s\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" ascii //weight: 1
        $x_1_24 = "%s\\WindowsUpdate.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (23 of ($x*))
}

rule Trojan_Win64_InfoStealer_C_2147984323_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.C!AMTB"
        threat_id = "2147984323"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "AutoStealRun" ascii //weight: 2
        $x_2_2 = "Steal ALL" ascii //weight: 2
        $x_1_3 = "Stealer" ascii //weight: 1
        $x_1_4 = "GrabTdata" ascii //weight: 1
        $x_1_5 = "workstation locked" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 3 of ($x_1_*))) or
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_InfoStealer_AAE_2147984415_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.AAE!AMTB"
        threat_id = "2147984415"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "C:\\agent\\_work\\1\\s\\build\\x64\\Release\\SynTPEnh.pdb" ascii //weight: 10
        $x_2_2 = "SynTPEnh.exe" wide //weight: 2
        $x_2_3 = {68 74 74 70 73 3a 2f 2f 6b 69 74 73 75 2e 63 63 2e 63 64 2f 78 2f 6d 2f [0-26] 2e 62 69 6e}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_InfoStealer_PAK_2147984853_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/InfoStealer.PAK!MTB"
        threat_id = "2147984853"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "InfoStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ram_mb=" ascii //weight: 1
        $x_1_2 = "SELECT host_key, name, encrypted_value FROM cookies" ascii //weight: 1
        $x_1_3 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii //weight: 1
        $x_1_4 = "hnfanknocfeofbddgcijnmhnfnkdnaad" ascii //weight: 1
        $x_1_5 = "json/?fields=countryCode" ascii //weight: 1
        $x_1_6 = "webhooks/1580509885026672702/LfJVlU4ljYfemrBabxpHO4Dqwal7AckRZg702KhJ_3eNh6YpHmeGBv-moGp7ipW_se5O" ascii //weight: 1
        $x_1_7 = ".zip.part" ascii //weight: 1
        $x_1_8 = "/sendDocument" ascii //weight: 1
        $x_1_9 = "%LOCALAPPDATA%\\Microsoft\\OneAuth" ascii //weight: 1
        $x_1_10 = "gwinsqlite3.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

