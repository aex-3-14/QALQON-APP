package uz.qalqon.app.security

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.ui.MainActivity
import uz.qalqon.app.vpn.Quad9VpnService

class GuardTileService : TileService() {
    override fun onStartListening() { super.onStartListening(); updateTile() }
    override fun onClick() {
        super.onClick()
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra("qalqon_destination", "home")
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun updateTile() {
        qsTile?.apply {
            val active = Prefs.accepted(this@GuardTileService) &&
                Prefs.vpnAllowed(this@GuardTileService) &&
                !Prefs.isPaused(this@GuardTileService) &&
                Quad9VpnService.isRunning
            state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            label = "QALQON"
            updateTile()
        }
    }
}
