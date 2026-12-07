package com.soban.mobile
object NativeScanner { init { System.loadLibrary("soban_mobile_core") }; external fun scan(label:String,data:ByteArray,hdb:String,hsb:String):String }
