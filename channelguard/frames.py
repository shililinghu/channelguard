"""Keep the native frame for Windows snap, system menu and DPI changes."""
import ctypes as C
import sys
from PySide6 import QtCore,QtWidgets as W

def tint(hwnd):
    api=C.windll.dwmapi.DwmSetWindowAttribute
    def set_value(attr,value):
        v=C.c_uint(value)
        return api(C.c_void_p(hwnd),attr,C.byref(v),C.sizeof(v))
    if set_value(20,1):set_value(19,1)
    return [set_value(k,v) for k,v in ((35,0x24140D),(36,0xE7F3F7),(34,0x5D3F29))]

class Frames(QtCore.QObject):
    def eventFilter(self,w,e):
        if e.type()==QtCore.QEvent.Show and isinstance(w,(W.QMainWindow,W.QDialog)) and w.isWindow():
            tint(int(w.winId()))
        return False

def install(app):
    if sys.platform=='win32' and app.platformName()=='windows':
        app.frames=Frames(app)
        app.installEventFilter(app.frames)
