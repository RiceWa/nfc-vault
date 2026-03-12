package com.example.nfcvault

import android.app.PendingIntent
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.MifareClassic
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {

    private var nfcAdapter: NfcAdapter? = null
    private lateinit var pendingIntent: PendingIntent

    // UI state: drives Compose recomposition when NFC events occur.
    private var unlocked by mutableStateOf(false)
    private var statusMessage by mutableStateOf("Scan NFC card to continue")

    // Fixed token the app expects to find on the card
    // Change this into a Hash and store in a secure location later
    private val expectedPassword = "A84F2C91B7D4"

    // Fixed storage location on the tag
    private val targetSector = 2
    private val targetBlock = 8

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Determine whether this device supports NFC.
        nfcAdapter = NfcAdapter.getDefaultAdapter(this)

        // Ensure NFC scans are routed to this activity while in the foreground.
        pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, javaClass).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_MUTABLE
        )

        // Render the UI; it reacts to `unlocked` and `statusMessage`.
        setContent {
            AppContent(
                nfcAvailable = nfcAdapter != null,
                unlocked = unlocked,
                statusMessage = statusMessage,
                onLockAgain = {
                    unlocked = false
                    statusMessage = "Scan NFC card to continue"
                }
            )
        }
    }

    override fun onResume() {
        super.onResume()
        // Enable NFC foreground dispatch so onNewIntent receives tag scans.
        nfcAdapter?.enableForegroundDispatch(this, pendingIntent, null, null)
    }

    override fun onPause() {
        super.onPause()
        // Disable foreground dispatch when the app is not active.
        nfcAdapter?.disableForegroundDispatch(this)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)

        // NFC scan entry point: extract the tag and validate it is MIFARE Classic.
        val tag: Tag = intent.getParcelableExtra(NfcAdapter.EXTRA_TAG) ?: return
        Log.d("NFC", "Tag discovered")

        val mifare = MifareClassic.get(tag)
        if (mifare == null) {
            unlocked = false
            statusMessage = "This tag is not supported as MIFARE Classic on this phone"
            return
        }

        // Read and validate the configured block on the tag.
        checkFixedBlock(mifare)
    }

    private fun checkFixedBlock(mifare: MifareClassic) {
        // Try common keys; sector must authenticate before any block read.
        val candidateKeys = listOf(
            MifareClassic.KEY_DEFAULT,
            MifareClassic.KEY_NFC_FORUM,
            MifareClassic.KEY_MIFARE_APPLICATION_DIRECTORY
        )

        try {
            statusMessage = "Connecting to tag..."
            mifare.connect()

            Log.d("NFC", "Type: ${mifare.type}")
            Log.d("NFC", "Size: ${mifare.size}")
            Log.d("NFC", "Sector count: ${mifare.sectorCount}")
            Log.d("NFC", "Block count: ${mifare.blockCount}")

            if (!isValidDataBlock(mifare, targetSector, targetBlock)) {
                unlocked = false
                statusMessage = "Configured sector/block is invalid"
                return
            }

            // Authenticate the target sector with any known key.
            val authMode = authenticateSector(mifare, targetSector, candidateKeys)
            if (authMode == null) {
                unlocked = false
                statusMessage = "Authentication failed for sector $targetSector"
                Log.d("NFC", "Authentication failed for sector $targetSector")
                return
            }

            Log.d("NFC", "Authenticated sector $targetSector with Key $authMode")

            // Read and compare the block data to the expected password token.
            val raw = mifare.readBlock(targetBlock)
            val hex = raw.joinToString(" ") { "%02X".format(it) }
            val text = decodeBlock(raw)

            Log.d("NFC", "Block $targetBlock hex = $hex")
            Log.d("NFC", "Block $targetBlock text = '$text'")

            val expectedBytes = encodeBlock(expectedPassword)

            if (raw.contentEquals(expectedBytes)) {
                unlocked = true
                statusMessage = "Correct tag detected. Unlocked."
                Log.d("NFC", "Password matched")
            } else {
                unlocked = false
                statusMessage = "Wrong tag or password not programmed"
                Log.d("NFC", "Password mismatch")
            }

        } catch (e: Exception) {
            unlocked = false
            statusMessage = "NFC error: ${e.message ?: "unknown error"}"
            Log.e("NFC", "Error reading tag", e)
        } finally {
            // Always release the tag connection.
            try {
                mifare.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun authenticateSector(
        mifare: MifareClassic,
        sector: Int,
        candidateKeys: List<ByteArray>
    ): String? {
        // Attempt authentication with Key A then Key B for each candidate key.
        for (key in candidateKeys) {
            if (mifare.authenticateSectorWithKeyA(sector, key)) {
                return "A"
            }
            if (mifare.authenticateSectorWithKeyB(sector, key)) {
                return "B"
            }
        }
        return null
    }

    private fun isValidDataBlock(
        mifare: MifareClassic,
        sector: Int,
        block: Int
    ): Boolean {
        // Verify that sector/block exist and the block is not the trailer block.
        if (sector < 0 || sector >= mifare.sectorCount) return false
        if (block < 0 || block >= mifare.blockCount) return false

        val firstBlock = mifare.sectorToBlock(sector)
        val blockCount = mifare.getBlockCountInSector(sector)
        val trailerBlock = firstBlock + blockCount - 1

        return block in firstBlock until trailerBlock
    }

    private fun decodeBlock(bytes: ByteArray): String {
        // Decode UTF-8 text from a 16-byte MIFARE Classic block.
        return bytes.toString(Charsets.UTF_8)
            .trimEnd('\u0000')
            .trim()
    }

    private fun encodeBlock(text: String): ByteArray {
        // Encode text into a fixed 16-byte block (zero-padded).
        val result = ByteArray(MifareClassic.BLOCK_SIZE)
        val source = text.toByteArray(Charsets.UTF_8)
        val count = minOf(source.size, result.size)
        System.arraycopy(source, 0, result, 0, count)
        return result
    }
}

@androidx.compose.runtime.Composable
fun AppContent(
    nfcAvailable: Boolean,
    unlocked: Boolean,
    statusMessage: String,
    onLockAgain: () -> Unit
) {
    // Main UI surface; switches based on NFC availability and unlock state.
    Surface(modifier = Modifier.fillMaxSize()) {
        when {
            !nfcAvailable -> {
                // Device has no NFC hardware.
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(
                        text = "NFC not available on this device",
                        style = MaterialTheme.typography.headlineMedium
                    )
                }
            }

            !unlocked -> {
                // Locked state: prompt user to scan a card.
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(
                        text = "NFC Vault Locked",
                        style = MaterialTheme.typography.headlineMedium
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(
                        text = statusMessage,
                        style = MaterialTheme.typography.bodyLarge
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = "Hold your MIFARE Classic card near the phone",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }

            else -> {
                // Unlocked state: show protected content and allow relock.
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(
                        text = "Unlocked",
                        style = MaterialTheme.typography.headlineMedium
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(
                        text = "Protected app content goes here",
                        style = MaterialTheme.typography.bodyLarge
                    )
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(onClick = onLockAgain) {
                        Text("Lock again")
                    }
                }
            }
        }
    }
}
