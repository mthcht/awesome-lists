rule Trojan_Win64_CookieMorpher_AD_2147983859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CookieMorpher.AD!MTB"
        threat_id = "2147983859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CookieMorpher"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {89 c8 99 41 f7 fb 41 0f b6 04 10 41 30 04 09 48 83 c1 01 41 39 ca}  //weight: 3, accuracy: High
        $x_2_2 = {89 c8 99 41 f7 f9 41 0f b6 04 10 41 30 04 0a 48 83 c1 01 4c 39 d9}  //weight: 2, accuracy: High
        $x_1_3 = "PSAG-Ageent/3.0" ascii //weight: 1
        $x_1_4 = "PSAG_AGENT_CFG" ascii //weight: 1
        $x_1_5 = "PSAG_CMD_VERBOSE" ascii //weight: 1
        $x_1_6 = "PSAG_HTTP_VERBOSE" ascii //weight: 1
        $x_1_7 = "PSAG_SYNC_VERBOSE" ascii //weight: 1
        $x_1_8 = "psag_mssql_meta_from_payload" ascii //weight: 1
        $x_1_9 = "api/v1/sync" ascii //weight: 1
        $x_1_10 = "api/v2/sync" ascii //weight: 1
        $x_1_11 = "agent_startup" ascii //weight: 1
        $x_1_12 = "agent_shutdown" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CookieMorpher_AMTB_2147983917_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CookieMorpher!AMTB"
        threat_id = "2147983917"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CookieMorpher"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cookie_staging" ascii //weight: 1
        $x_1_2 = "test.staticvpn.us" ascii //weight: 1
        $x_1_3 = "Global\\PSAG-%s" ascii //weight: 1
        $x_1_4 = "\\Temp\\_DF%.6s%c.flg" ascii //weight: 1
        $x_1_5 = "%lspsag-script-%lu.ps1" ascii //weight: 1
        $x_1_6 = "psag-agent %s starting instance" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

