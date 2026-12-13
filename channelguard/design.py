from PySide6 import QtCore,QtGui,QtWidgets as W
import math,os

class CurrentPanel(W.QFrame):
    def paintEvent(self,event):
        p=QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.Antialiasing)
        w,h=self.width(),self.height()
        clip=QtGui.QPainterPath()
        clip.addRoundedRect(QtCore.QRectF(self.rect()),18,18)
        p.setClipPath(clip)
        base=QtGui.QLinearGradient(0,0,w,h)
        base.setColorAt(0,QtGui.QColor('#182B46'))
        base.setColorAt(1,QtGui.QColor('#37557A'))
        p.fillPath(clip,base)
        for i in range(32):
            line=QtGui.QPainterPath()
            for x in range(0,w+5,4):
                u=x/w
                y=h*(.54+i*.017+.22*math.sin(8*u+i*.07)-.47*math.exp(-((u-.87+i*.003)/.118)**2))
                if x:line.lineTo(x,y)
                else:line.moveTo(x,y)
            ink=QtGui.QLinearGradient(0,0,w,0)
            ink.setColorAt(.46,QtGui.QColor(160,190,217,0))
            ink.setColorAt(.86,QtGui.QColor(244,189,103,194-i*4))
            ink.setColorAt(1,QtGui.QColor(230,212,192,112))
            p.setPen(QtGui.QPen(QtGui.QBrush(ink),1.15))
            p.drawPath(line)
        p.end()

def glyph(code):
    if not hasattr(glyph,'font_id'):
        glyph.font_id=QtGui.QFontDatabase.addApplicationFont(os.path.join(os.environ['WINDIR'],'Fonts','segmdl2.ttf'))
    icon=QtGui.QIcon()
    for state,color in ((QtGui.QIcon.Off,'#AFBED2'),(QtGui.QIcon.On,'#F4BD67')):
        pix=QtGui.QPixmap(48,48)
        pix.fill(QtCore.Qt.transparent)
        p=QtGui.QPainter(pix)
        f=QtGui.QFont('Segoe MDL2 Assets')
        f.setPixelSize(38)
        p.setFont(f);p.setPen(QtGui.QColor(color))
        p.drawText(pix.rect(),QtCore.Qt.AlignCenter,chr(code))
        p.end()
        icon.addPixmap(pix,QtGui.QIcon.Normal,state)
    return icon

THEME="""
QWidget {color:#F7F3E7;font-size:14px;}
QMainWindow,QDialog,QFrame#toolboxPage {background:#0D1424;}
QFrame#sidebar,QStatusBar {background:#101C30;border:0;}
QLabel#brand {font-size:24px;}
QLabel#small {font-size:12px;color:#AFBED2;}
QLabel#muted {color:#C6D4E5;font-size:13px;}
QLabel#eyebrow {font-size:11px;color:#F4BD67;letter-spacing:2px;}
QLabel#stat {font-size:23px;color:#F7F3E7;font-weight:600;}
QLabel#hero {font-size:25px;font-weight:700;color:#F7F3E7;}
QLabel#mint {color:#A3DACA;font-weight:600;font-size:13px;}
QFrame#card {border-radius:15px;background:#14243C;border:1px solid #293F5D;}
QPushButton {border-radius:8px;padding:8px 13px;background:#203754;border:1px solid #37557A;font-size:13px;}
QPushButton#nav {padding:13px 14px;font-size:14px;}
QPushButton#nav:hover {background:#182B46;}
QPushButton#nav:checked {background:#3B3640;color:#F4BD67;border:0;border-radius:10px;font-weight:600;}
QPushButton#primary {background:#F4BD67;border-color:#F4BD67;color:#222032;}
QPushButton#primary:disabled {background:#283F5D;color:#C6D4E5;border-color:#283F5D;}
QTableWidget {background:#14243C;alternate-background-color:#182B46;border-radius:12px;border:1px solid #293F5D;selection-background-color:#304E71;font-size:13px;}
QHeaderView::section {background:#203754;color:#AFBED2;padding:10px;}
QTableWidget::item {padding:6px 10px;}
QMenu {padding:6px;border:1px solid #37557A;}
QMenu::item {padding:9px 22px;}
QMenu::item:selected {background:#304E71;}
QStatusBar {color:#AFBED2;font-size:12px;}
"""

THEME+="""
QCheckBox::indicator {width:15px;height:15px;border:2px solid #52627a;border-radius:6px;background:#101C30;}
QCheckBox::indicator:checked {background:#F4BD67;border:3px solid #906C47;border-radius:7px;}
QCheckBox::indicator:hover {border-color:#F4BD67;}
QPushButton#danger {color:#FFAC96;background:#302531;border:1px solid #55343e;}
QPushButton#danger:hover {background:#49313a;}
QPushButton:disabled {color:#8394a9;}
QStatusBar::item {border:none;}
"""

THEME+="""
QPushButton#primary:hover:enabled {background:#FFD79B;border-color:#FFD79B;}
QPushButton#primary:pressed:enabled {background:#E5A64E;}
QPushButton#primary:disabled {background:#283F5D;color:#B4C2D4;border-color:#37557A;}
QPushButton#nav:checked {background:#393443;color:#FFD18A;}
QTableWidget::item:selected {color:#FFF5E2;background:#304E71;}
QHeaderView::section {color:#C6D4E5;}
QLabel#brand {color:#F7F3E7;}
QPushButton:focus,QComboBox:focus {border:1px solid #F4BD67;}
"""
