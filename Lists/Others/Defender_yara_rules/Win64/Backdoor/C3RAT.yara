rule Backdoor_Win64_C3RAT_A_2147984436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/C3RAT.A!AMTB"
        threat_id = "2147984436"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "C3RAT"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "schtasks /delete /tn \"\\Microsoft\\Windows\\Themes\\ThemeInit\" /f & schtasks /delete /tn \"ThemeInitBoot\" /f" ascii //weight: 2
        $x_2_2 = "schtasks /delete /tn \"ThemeInitWD\" /f & schtasks /delete /tn \"RuntimeBroker\" /f" ascii //weight: 2
        $x_2_3 = "del /f \"%APPDATA%\\Microsoft\\Windows\\Themes\\themeinit.exe\"" ascii //weight: 2
        $x_2_4 = "del /f \"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\themeinit.bat\"" ascii //weight: 2
        $x_2_5 = "shell|cd|pwd|ls|cat|rm|mkdir|mv|cp|chmod|download|upload|fetch|find|ps|kill|screenshot|persist|reg|sysinfo|net|env|drives|" ascii //weight: 2
        $x_2_6 = "sleep|clip|hashdump|keylog|keylog_start|keylog_dump|keylog_stop|socks_on|intranet|pingsweep|portscan|sweep|shares|cred|lateral|" ascii //weight: 2
        $x_1_7 = "C3CRED kind=keylog user= pass=" ascii //weight: 1
        $x_1_8 = "C3HASHDUMP sam=" ascii //weight: 1
        $x_1_9 = "PoliciesRun=LogonScript=C3CHUNK off=OPEN" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

