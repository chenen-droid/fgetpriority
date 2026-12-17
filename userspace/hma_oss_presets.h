/* SPDX-License-Identifier: GPL-2.0-only */
/* Generated from HMA-OSS preset classes (GPL-2.0, frknkrc44/HMA-OSS). */
#ifndef HMA_OSS_PRESETS_H
#define HMA_OSS_PRESETS_H
#include <stddef.h>

static const char *const hma_preset_accessibility_apps[] = {
    NULL,
};

static const char *const hma_preset_custom_rom[] = {
    "io.chaldeaprjkt.gamespace",
    "powersaver.pro",
};

static const char *const hma_preset_detector_apps[] = {
    "com.reveny.nativecheck",
    "icu.nullptr.nativetest",
    "io.github.rabehx.securify",
    "com.zhenxi.hunter",
    "io.github.vvb2060.mahoshojo",
    "io.github.huskydg.memorydetector",
    "org.akanework.checker",
    "icu.nullptr.applistdetector",
    "com.byxiaorun.detector",
    "com.kimchangyoun.rootbeerFresh.sample",
    "com.androidfung.drminfo",
    "com.kikyps.crackme",
    "org.matrix.demo",
    "com.rem01gaming.disclosure",
    "luna.safe.luna",
    "com.AndroLua",
    "com.detect.mt",
    "io.liankong.riskdetector",
    "com.suisho.rc",
    "com.ahmed.security_tester",
    "id.my.pjm.qbcd_okr_dvii",
    "wu.Zygisk.Detector",
    "com.atominvention.rootchecker",
    "com.joeykrim.rootcheck",
    "com.longz.detector",
    "com.anycheck.app",
    "by.sheerboy.femboydetector",
    "com.juanma0511.rootdetector",
    "com.lingqing.detector",
    "com.android.nativetest",
    "com.youhu.laifu",
    "wu.Rookie.Detector",
    "com.fkjc.zcro",
    "wu.keyChain.test",
    "at.persie0.root_detection_app",
    "at.austriao.fake_gps_detector_app",
    "io.ngankbakaa.lineage.detector",
    "com.dexprotector.detector.envchecks",
    "krypton.tbsafetychecker",
    "gr.nikolasspyr.integritycheck",
    "com.henrikherzig.playintegritychecker",
    "com.thend.integritychecker",
    "com.flinkapps.safteynet",
    "com.bryancandi.knoxcheck",
};

static const char *const hma_preset_root_apps[] = {
    "io.github.a13e300.ksuwebui",
    "com.fox2code.mmm",
    "id.kuato.diskhealth",
    "com.sunilpaulmathew.debloater",
    "com.garyodernichts.downgrader",
    "eu.roggstar.getmitokens",
    "io.github.domi04151309.powerapp",
    "eu.roggstar.luigithehunter.batterycalibrate",
    "at.or.at.plugoffairplane",
    "tk.giesecke.phoenix",
    "com.corphish.nightlight.generic",
    "com.zinaro.cachecleanerwidget",
    "de.buttercookie.simbadroid",
    "simple.reboot.com",
    "ru.evgeniy.dpitunnel",
    "ca.mudar.fairphone.peaceofmind",
    "com.gitlab.giwiniswut.rwremount",
    "com.machiav3lli.backup",
    "com.bartixxx.opflashcontrol",
    "org.nuntius35.wrongpinshutdown",
    "ru.nsu.bobrofon.easysshfs",
    "x1125io.initdlight",
    "com.byyoung.setting",
    "web1n.stopapp",
    "org.adaway",
    "com.mrsep.ttlchanger",
    "mattecarra.accapp",
    "io.github.saeeddev94.pixelnr",
    "com.js.nowakelock",
    "me.twrp.twrpapp",
    "com.slash.batterychargelimit",
    "com.valhalla.thor",
    "me.itejo443.bindhosts",
    "com.softwarebakery.drivedroid",
    "com.tester.wpswpatester",
    "com.paget96.lsandroid",
    "ua.polodarb.gmsflags",
    "ua.polodarb.gmsflags.reborn",
    "com.tortel.syslog",
    "com.jhc.detach",
    "com.rk.taskmanager",
    "be.mygod.vpnhotspot",
    "com.emanuelef.remote_capture",
    "com.mayank.rucky",
    "org.csploit.android",
    "whid.usb.injector",
    "de.tu_darmstadt.seemoo.nexmon",
    "remote.hid.keyboard.client",
    "de.srlabs.snoopsnitch",
    "com.hijacker",
    "su.sniff.cepter",
    "me.jsonet.jshook",
    "com.simo.fhook",
    "Core Edition",
    "com.omarea.vtools",
    "james.dsp",
    "flar2.exkernelmanager",
    "com.franco.kernel",
    "com.lybxlpsv.kernelmanager",
    "com.html6405.boefflakernelconfig",
    "ccc71.st.cpu",
    "com.umang96.radon",
    "com.rve.rvkernelmanager",
    "id.xms.xtrakernelmanager",
};

static const char *const hma_preset_shizuku_dhizuku[] = {
    "com.rosan.dhizuku",
};

static const char *const hma_preset_sus_apps[] = {
    "com.reveny.vbmetafix.service",
    "berserker.android.apps.sshdroid",
    "com.iamaner.oneclickfreeze",
    "com.shamanland.privatescreenshots",
    "org.connectbot",
    "com.devolutions.remotedesktopmanager",
    "com.anydesk.anydeskandroid",
    "com.carriez.flutter_hbb",
    "com.happymod.apk",
    "com.pd.pdhelper",
    "cm.aptoide.pt",
    "com.speedsoftware.rootexplorer",
    "me.zhanghai.android.files",
    "com.lonelycatgames.Xplore",
    "org.fossify.filemanager",
    "com.amaze.filemanager",
    "com.ceco.gravitybox.unlocker",
};

static const char *const hma_preset_xposed[] = {
    "org.frknkrc44.hma_oss",
};

struct hma_static_preset {
    const char *name;
    const char *const *packages;
    size_t count;
};

static const struct hma_static_preset hma_static_presets[] = {
    { "accessibility_apps", hma_preset_accessibility_apps, 0 },
    { "custom_rom", hma_preset_custom_rom, 2 },
    { "detector_apps", hma_preset_detector_apps, 44 },
    { "root_apps", hma_preset_root_apps, 64 },
    { "shizuku_dhizuku", hma_preset_shizuku_dhizuku, 1 },
    { "sus_apps", hma_preset_sus_apps, 17 },
    { "xposed", hma_preset_xposed, 1 },
};
#define HMA_STATIC_PRESET_COUNT (sizeof(hma_static_presets) / sizeof(hma_static_presets[0]))

#endif /* HMA_OSS_PRESETS_H */
