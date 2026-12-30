// A-1 Android shell (run 6 Phase 4): scan a pockpass pairing QR with the real camera, seal a
// credential with the gated crypto-core, hand it to the relay over wss, and verify the ack the
// extension sends back through the same channel.
//
// Dependency-light by choice, and the redesign branch (`docs/OWNER_DECISIONS.md` D-DESIGN) moved exactly
// two items on that list, in stages 1 and 2: this activity extends `androidx.appcompat.app.AppCompatActivity`
// because `res/values/themes.xml` now parents a Material3 theme and a Material3 theme is an AppCompat theme
// (the theme and the base class are one change, not two), and `res/layout/activity_main.xml` — a file that
// used to describe a screen nothing inflated — is now the screen `onCreate` inflates. No artifact is newly
// declared: `androidx.appcompat:appcompat:1.7.0` and `com.google.android.material:material:1.12.0` were
// already in `a1-shell/build.gradle`, used by no line of code. Still no third-party networking, no
// third-party crypto other than the Bouncy Castle artifact the gated core already pins, and one QR decoder
// (com.google.zxing:core) chosen in docs/DECISIONS.md D55's measurement set. Every log line is a
// measurement step, so logcat is the receipt: a step that did not happen is absent from the log rather than
// assumed.
//
// The credential is generated at run time by this class from SecureRandom and never appears in a
// log, an intent, a file or a command line: the log carries its SHA-256 prefix so the extension
// side can prove it opened the same 512 bytes without this file or logcat ever holding the bytes.
package com.pockpass.android

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.media.Image
import android.media.ImageReader
import android.os.Build
import android.os.Bundle
import android.os.HandlerThread
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.util.Log
import android.net.Uri
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
// Stage 1 of D-DESIGN: `AppCompatActivity` is what a Material3 (AppCompat) theme requires. Stage 2 is what
// makes it matter: `res/layout/activity_main.xml` is inflated by `onCreate`, and the theme's
// `viewInflaterClass` is `com.google.android.material.theme.MaterialComponentsViewInflater`, so a `<Button>`
// in that file inflates as a `MaterialButton` and a `<TextView>` as a `MaterialTextView`. The two buttons
// this class still builds in code are `MaterialButton`s so the screen has one look rather than two.
// `Theme.AppCompat`, which every Material3 theme descends from, itself parents the platform's
// `Theme.Material`, so the `android:*` items in `themes.xml` keep resolving for the framework
// `TextView`/`EditText` views this class builds.
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.io.InputStreamReader
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import pockpass.crypto.AckFormat
import pockpass.crypto.Bytes
import pockpass.crypto.Credential
import pockpass.crypto.CredentialLayout
import pockpass.crypto.Hpke
import pockpass.crypto.Info
import pockpass.crypto.Qr

/**
 * Stage 1 of `docs/OWNER_DECISIONS.md` D-DESIGN: the base class here and the theme parent in
 * `res/values/themes.xml` moved together, and nothing this class *does* moved. The camera open/close
 * path, the frame→luminance→QR decode, the pairing countdown, the credential send, the approval gate
 * and every `say(...)` outcome are the ones the phone has been reading since round 1.13, and the
 * revert rule for this branch is measured against those readings, not against a screenshot.
 */
class MainActivity : AppCompatActivity() {
    private val random = SecureRandom()
    private var cameraThread: HandlerThread? = null
    private var imageReader: ImageReader? = null
    private var captureSession: CameraCaptureSession? = null
    private var cameraDevice: CameraDevice? = null
    /**
     * The camera preview. A TextureView, not a SurfaceView: PockpassTheme sets an opaque
     * `windowBackground` (#0a0e17), and a SurfaceView left at its default Z-order is composited
     * *behind* the window — so the feed can be perfectly healthy, `camera_preview ok` in the log, and
     * still invisible on the screen. A TextureView is drawn inside the view hierarchy, so what camera2
     * writes to it is what the user sees.
     */
    private var previewView: TextureView? = null

    /**
     * The live texture from `onSurfaceTextureAvailable`, and nothing else. A Surface is never cached
     * across camera2 callbacks: `SurfaceHolder.getSurface()` returns an object that survives the death
     * of the surface behind it, and handing that abandoned Surface to `createCaptureSession` throws
     * `IllegalArgumentException: Surface was abandoned` on the camera HandlerThread — a FATAL
     * EXCEPTION, not a caught error. That is the crash this shell had.
     */
    @Volatile
    private var previewTexture: SurfaceTexture? = null

    /** Per-session preview surface, released when the session dies. Never reused across sessions. */
    private var previewSurface: Surface? = null
    private var statusText: TextView? = null
    private var relayInput: EditText? = null

    // Run 15: first-run setup and in-app settings. The setup panel is the screen a phone that has never
    // saved a relay address sees; the settings button toggles the relay section it replaces on the main
    // panel. Both write the same §6.2(d) key through the same store.
    private var setupPanel: android.widget.LinearLayout? = null
    private var setupRelayInput: EditText? = null
    private var setupError: TextView? = null
    private var settingsButton: Button? = null
    private var relaySection: android.widget.LinearLayout? = null

    /** Run 19: the biometric choice, in the same settings section as the relay address. Checked is
     *  the M2b-5 rule; unchecked sends the credential after the on-screen approval alone. */
    private var biometricCheckbox: CheckBox? = null

    /** Run 15: the one "Open app settings" button of this launch, moved rather than duplicated if
     *  the camera permission is denied more than once. Lives in the controls panel, not the relay row. */
    private var cameraPermissionSettingsButton: Button? = null

    // M2b-4: the approval prompt and its two answers. They live in `res/layout/activity_main.xml`, hidden
    // until a pairing needs them, so a launch that never pairs never shows a button nobody asked for.
    // The heading is the section label; the question itself is `ApprovalGate.promptText`.
    private var approvalHeading: TextView? = null
    private var approvalText: TextView? = null
    private var approveButton: Button? = null
    private var denyButton: Button? = null

    // M2b-6: the two fields the credential is filled into, after the ack. Hidden until then.
    private var usernameField: EditText? = null
    private var passwordField: EditText? = null
    private var clearCredentialButton: Button? = null

    // Run 16 (owner field feedback): the password field starts masked, and the eye beside it is the
    // only reveal - ten seconds, then hidden again on its own. The deadline is the window's arithmetic
    // ([PasswordReveal]); the handler owns the auto-hide; the button carries the state in its icon and
    // its content description, because an icon alone is not a state a screen reader can read.
    private var passwordRevealButton: ImageButton? = null
    private var passwordRevealUntilMs = 0L
    private var passwordRevealAutoHide: Runnable? = null
    private val passwordRevealHandler = android.os.Handler(android.os.Looper.getMainLooper())

    // Run 17 (owner field feedback: the autofill bug): the pause-hold. Picking a saved login pauses the
    // activity - the autofill picker is an activity of its own - and the old `onPause` cleared the
    // credential out from under the fill: session cancelled, fields emptied, visibility gone. The hold
    // defers the clear by [CredentialHold.GRACE_MS]; a resume inside the grace voids it (the pause was
    // a system UI, not the person leaving), a pause past the grace is a real backgrounding and the
    // deferred runnable ends the credential then. `CredentialHoldTest` carries the three rules.
    private val credentialHold = CredentialHold()
    private var pauseCredentialClear: Runnable? = null
    private val pauseCredentialClearHandler = android.os.Handler(android.os.Looper.getMainLooper())

    /** M2b-8: the button that completes a pairing. It is on screen only while a pairing is open. */
    private var sendCredentialButton: Button? = null

    // Stage 3 of D-DESIGN: the two pieces that make the states of a pairing visible on a phone-sized
    // window. `controlsScroll` is the row panel — `revealControlsRow` scrolls the row that needs an answer
    // into view rather than leaving the person to find it. `pairingProgress` is the pairing window drawn as
    // a bar, fed by the same seconds the status line prints; it changes no deadline and is read by nothing
    // but the eye.
    private var controlsScroll: ScrollView? = null
    private var pairingProgress: LinearProgressIndicator? = null

    /**
     * M2b-8: the pairing runs in two acts — a scan opens it, Send completes it. This object owns that
     * order and every refusal along the way; the shell below is the UI, the gates and the crypto around it.
     */
    private val pairingSequence by lazy { PairingSequence() }

    /** Keeps "a pairing is open, frames are being ignored" to one log row instead of one per frame. */
    @Volatile
    private var pairingHoldLogged = false

    /** The §4.3 info string built at the scan, held until the pairing is sent or cleared. Not secret. */
    private var pendingInfo: ByteArray? = null

    /** The origin the open pairing is for, so the countdown label can name it (§9). */
    private var pendingOrigin: String? = null

    /** True while a Send is running, so a second tap cannot start a second exchange. */
    @Volatile
    private var sendInFlight = false

    /** The countdown ticker. UI-thread only: it writes the label, never a log line per tick. */
    private val countdownHandler = android.os.Handler(android.os.Looper.getMainLooper())

    /**
     * Run 15: until this instant, the countdown tick does not write the status line. A refusal that put
     * the pairing back ([refuseAfterNoSend]) posts its own message, and the tick - which runs a second
     * later and every second after - would overwrite it before it could be read. The hold is bounded:
     * five seconds is one sentence read at a normal pace, and after it the tick's line ("pairing open …
     * tap Send") is the truer statement anyway. A new scan clears the hold in [openPairing].
     */
    private var countdownStatusHoldUntilMs = 0L
    private var countdownTick: Runnable? = null

    /** Non-null while an approval prompt is open; the buttons resolve it by counting it down. */
    private var approvalLatch: CountDownLatch? = null

    @Volatile
    private var approvalAction: String = ""

    /** The credential this pairing generated, for as long as the shell still holds it (M2b-7). */
    @Volatile
    private var liveUsername: String? = null

    @Volatile
    private var livePassword: String? = null

    /** The relay this launch dials, resolved once in onCreate. Null means this phone dials nothing. */
    private var relay: RelayEndpoint? = null

    /** Why the phone dials nothing, so a later refusal names the real reason instead of guessing. */
    private var relayCode: String = "relay_not_configured"
    private var relayUserMessage: String = RelaySettings.MSG_NOT_CONFIGURED

    /**
     * The sentence a relay refusal produced during this exchange, or null when nothing refused.
     * pairing() uses it to keep §9's message on screen instead of overwriting it with "no ack".
     */
    private var relayRefusal: String? = null

    @Volatile
    private var frameTaken = false

    /** True while the TextureView's texture exists — camera2 may not open before this. */
    @Volatile
    private var surfaceReady = false

    /**
     * True while an open attempt is in flight. `cameraDevice == null` is not a guard: `openCamera` is
     * asynchronous, so two surface callbacks 20 ms apart start two opens on one camera (logcat showed
     * exactly that pair), and the loser then builds a session on a device another callback already owns.
     */
    @Volatile
    private var cameraOpening = false

    /** Camera2 error code from the last failure, so a refusal can name the failure it actually saw. */
    @Volatile
    private var lastCameraError = -1

    /** Reopen attempts left after a camera error. The camera can still be held by the previous launch. */
    private var reopenBudget = 3

    /**
     * Run 14: whether the person has asked for the camera, as distinct from whether the app is *allowed*
     * to use it. Inactive on every launch, on every build: `checkSelfPermission` says what the OS permits,
     * and only a press of the Scan control says what the person wants. `maybeOpenCamera` refuses on this
     * before it looks at anything else, so a granted permission with no request opens no device, starts no
     * session and sends no repeating preview frame.
     *
     * A `ScanRequest` rather than a flag, because a camera being shut is not enough: §12p.2 asks whether the
     * OS still sees a client, and §12p.5 asks whether a return from Home reopens one. Both answers come from
     * which act ended the request, which is what the object records.
     */
    private val scanRequest = ScanRequest()

    /** Run 14: the control that carries that decision, and the line that states it while the camera is shut. */
    private var cameraToggle: MaterialButton? = null
    private var cameraHint: TextView? = null
    private var scannerFrame: ImageView? = null

    /**
     * Run 14: the size the camera actually writes into the preview texture, kept after [openCamera] chooses
     * it. A `TextureView` draws its texture across its own bounds, and the buffer the camera emits is almost
     * never the shape of the viewport: a 4:3 feed in a square viewport arrives squashed, which is the point
     * where a scanner stops looking like a window onto the room. [applyPreviewTransform] uses this to crop
     * the feed to the viewport instead of stretching it. It changes what is *displayed* only — the QR decoder
     * reads the `ImageReader` frames, which are a separate surface and are not touched by a view transform.
     */
    @Volatile
    private var previewBufferSize: android.util.Size? = null

    /**
     * Run 14: the Back press, held as a callback rather than as an override.
     *
     * `onBackPressed()` is deprecated on the Android this shell targets, and a deprecated hook is a hook a
     * later Android stops calling — which is how a Back press becomes "nothing happens to the prompt" again.
     * `OnBackPressedDispatcher` is the current one, and it is the only place this shell is allowed to
     * notice Back.
     */
    private lateinit var backPressGuard: OnBackPressedCallback

    /** True once CAMERA permission is granted — the camera opens only after all prerequisites are met. */
    @Volatile
    private var cameraPermissionGranted = false

    /** True once a relay address is saved — camera scanning only starts after this. */
    @Volatile
    private var relayConfigured = false

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        // Stage 2 of D-DESIGN: the screen is `res/layout/activity_main.xml`, inflated once here. Every
        // view below is looked up by id, which splits the two jobs cleanly: the layout owns what each view
        // is and where it sits, this file owns what each one does. The `setPadding(24, 24, 24, 24)` these
        // constructions carried is gone with them — spacing is margins in the layout now, and a
        // MaterialButton ignores `android:padding` in favour of its own insets.
        setContentView(R.layout.activity_main)

        // Stage 3: the panel that holds the rows a person answers, and the bar that draws the pairing
        // window. The panel is looked up because `revealControlsRow` needs it; the bar is looked up because
        // the countdown owns the seconds it draws.
        controlsScroll = findViewById(R.id.controls_scroll)
        pairingProgress = findViewById(R.id.pairing_progress)
        applyWindowInsets()

        statusText = findViewById(R.id.status_text)
        statusText?.text = "pockpass A-1: initializing…\n"
        // §6.2(d) says the phone connects only to "the relay address configured in the phone app's
        // settings", so the app has to be able to show that address and change it. The field is in the
        // layout; the code is what pre-fills it with whatever is saved.
        //
        // `android:inputType="textUri"` is the layout's choice and it is a correctness choice, not a look
        // choice: a plain text field auto-capitalises and auto-suggests, and a relay address that quietly
        // gains a capital letter is a host that does not resolve. It is also why the field declares
        // `importantForAutofill="no"`: this box holds an address, never a secret.
        relayInput = findViewById(R.id.relay_input)
        relayInput?.setText(RelaySettings.rawStored(this@MainActivity) ?: "")
        findViewById<Button>(R.id.save_relay_button)?.setOnClickListener { saveRelaySetting() }
        // Run 15 §4: the Test connection action in the Settings section - same handler as the setup
        // panel's, sitting before the save button so a typed address can be checked before it is kept.
        findViewById<Button>(R.id.relay_test_button)?.setOnClickListener { runConnectionTest(false) }
        // Run 19: the biometric choice. The stored value is read before the listener is attached, so
        // restoring the checkbox on launch never fires a save; the listener answers one tap only.
        biometricCheckbox = findViewById(R.id.biometric_checkbox)
        biometricCheckbox?.isChecked = BiometricSetting.required(this)
        biometricCheckbox?.setOnCheckedChangeListener { _, checked -> onBiometricSettingChanged(checked) }
        // Run 15: the settings toggle and the first-run setup panel. The section starts gone - a value
        // that changes about once in its life does not earn a permanent row - and the setup panel is
        // decided at launch from what is actually stored, below.
        settingsButton = findViewById(R.id.settings_button)
        settingsButton?.setOnClickListener { toggleRelaySection() }
        relaySection = findViewById(R.id.relay_section)
        setupPanel = findViewById(R.id.setup_panel)
        setupRelayInput = findViewById(R.id.setup_relay_input)
        setupError = findViewById(R.id.setup_error)
        findViewById<Button>(R.id.setup_save_button)?.setOnClickListener { finishFirstRunSetup() }
        // Run 15 §4: the same action on the setup panel, between the address and Get started.
        findViewById<Button>(R.id.setup_test_button)?.setOnClickListener { runConnectionTest(true) }
        // Run 15: diagnostics left the normal UI. The block used to be written into the status line at
        // every launch - a developer surface a person had to read past. It is now behind a long press on
        // the status line: undiscoverable by accident, still one gesture away for whoever needs it.
        statusText?.setOnLongClickListener {
            showDiagnostics()
            true
        }
        // M2b-4: §9 asks for a confirmation screen the person answers. The two answers are buttons, and
        // a pairing waits for one of them; nothing is sent while the window is open and unanswered. The
        // prompt and both answers are `gone` in the layout, so a launch that never pairs never shows a
        // button nobody asked for.
        approvalText = findViewById(R.id.approval_text)
        approvalHeading = findViewById(R.id.approval_heading)
        approveButton = findViewById(R.id.approve_button)
        denyButton = findViewById(R.id.deny_button)
        approveButton?.setOnClickListener { answerApproval(ApprovalGate.ACTION_APPROVE) }
        denyButton?.setOnClickListener { answerApproval(ApprovalGate.ACTION_DENY) }
        // M2b-6 / M2b-8: the two fields the credential is read out of. They are visible from the first
        // screen, because in M2b-8 they are the *input*: the person types what they want sent, and the
        // pairing sends what is in them. A debug build may leave them empty and fall back to a generated
        // credential; a release build refuses to invent one.
        //
        // Run 1.13: both fields are built from [CredentialScreen], which is the single description of this
        // screen and what `CredentialScreenTest` asserts on. In ENTRY mode each one carries its platform
        // hint (`username`, `password`), a real input type (`text`, `textPassword`) and
        // `importantForAutofill = YES`, so to the OS this is an ordinary login pair. The price of that is
        // that a provider may now offer to save what was typed into it, and the counterweight is
        // [cancelAutofillSession]: every end of a credential cancels the autofill context before the
        // fields are cleared, and a cancelled context is never offered to the provider as a save
        // (CredentialScreen's header quotes the platform on this). Both fields stay readable: the value is
        // something the person has to read in order to type it somewhere else. Run 16 changed how the
        // password half is readable: the field starts masked, and the eye beside it reveals it for ten
        // seconds ([PasswordReveal]) - reading what you typed is still the point, and the default answer
        // to "who else can see this screen" is nobody.
        usernameField = newCredentialField(CredentialScreen.username(CredentialScreen.Mode.ENTRY))
        val password = newCredentialField(CredentialScreen.password(CredentialScreen.Mode.ENTRY))
        passwordField = password
        // Stage 2: the two fields are added to the container the layout reserves for them
        // (`@id/credential_fields`), rather than being declared in XML. That is deliberate. Run 1.13 moved
        // their hints, input types and autofill flags into `CredentialScreen`, which is the single
        // description of that pair and what `CredentialScreenTest` asserts on; declaring them again in the
        // layout would put a second, unsynchronised copy of the same pair back into the tree — the drift
        // that run 1.13 removed, and the reason the old `activity_main.xml` described a screen the APK
        // did not run.
        //
        // Run 16: the password field rides in a horizontal row with its eye, because the reveal is an act
        // on that field and the act needs a control beside it. The row is built here for the same reason
        // the fields are: `CredentialScreen` describes the pair, and the row is where the pair sits.
        findViewById<LinearLayout>(R.id.credential_fields)?.let { slot ->
            slot.addView(usernameField)
            val passwordRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                )
            }
            passwordRevealButton = ImageButton(this).apply {
                // The icon states the state and the content description names it: hidden shows the eye
                // ("Show password"), revealed shows the struck eye ("Hide password"). Unlike the camera
                // control's static eye (run 15), this glyph is the state, so it swaps - the two states
                // are different facts about the value on screen, not the same control with a new verb.
                setImageResource(R.drawable.ic_eye)
                contentDescription = "Show password"
                // Borderless and transparent: the eye is a control on a field, not a button of its own.
                background = null
                setMinimumWidth(0)
                setPadding(24, 0, 24, 0)
                setColorFilter(getColor(R.color.pockpass_text_secondary))
                setOnClickListener { togglePasswordReveal() }
            }
            passwordRow.addView(
                password,
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f),
            )
            passwordRow.addView(passwordRevealButton)
            slot.addView(passwordRow)
        }
        // M2b-8: the act that sends. "There was no way to send that credential" was the complaint; this
        // button is the way, and it is on screen exactly while a pairing is waiting for it.
        sendCredentialButton = findViewById(R.id.send_credential_button)
        sendCredentialButton?.setOnClickListener { sendCredential() }
        clearCredentialButton = findViewById(R.id.clear_credential_button)
        clearCredentialButton?.setOnClickListener {
            // The deliberate "start over": the pairing sequence forgets the QR it consumed, so the next scan
            // of a fresh code can open a pairing. Without this, a consumed QR is refused by design.
            val wasPending = pairingSequence.isPending
            stopPairingCountdown("user_clear")
            pairingSequence.clear()
            pendingInfo = null
            pairingHoldLogged = false
            sendCredentialButton?.post { sendCredentialButton?.visibility = View.GONE }
            say("pairing_clear", "ok", "code=pairing_cleared reason=user_button was_pending=$wasPending next=scan_new_qr")
            clearCredential("button")
        }

        // Debug-only: QR text paste box (M2b-7 debug path — absent from release builds).
        var qrPasteBox: EditText? = null
        var qrPasteButton: Button? = null
        if (isDebugBuild()) {
            // Run 18: the box is a [QrPasteBox], not a plain EditText. "Nothing to autofill" used to be
            // an assumption this comment made; the platform disagrees with assumptions about editable
            // text views (TextView answers AUTOFILL_TYPE_TEXT on its own, and the AFAA heuristic path
            // admits not-important candidates by default), which is how the picker came to route the
            // username into this box. The subclass answers AUTOFILL_TYPE_NONE, which is what actually
            // keeps the box out of the autofill structure.
            qrPasteBox = QrPasteBox(this).apply {
                setSingleLine(true)
                hint = "Paste QR text here"
                // Deliberately not TYPE_TEXT_VARIATION_VISIBLE_PASSWORD. That variation tells the IME
                // "this is a password you are allowed to show", and autofill/password-suggestion services
                // answer it by offering a saved credential — which is how a password manager ends up
                // proposing a password in the box meant for the pairing text. The pairing payload is
                // base64url: no suggestions, nothing to save.
                setInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            }
            qrPasteButton = MaterialButton(this).apply { text = "Paste & scan QR" }
            qrPasteButton.setOnClickListener {
                val text = qrPasteBox?.text?.toString()?.trim() ?: ""
                if (text.isEmpty()) {
                    statusText?.post { statusText?.text = "pockpass A-1: paste QR text then tap Paste & scan\n" }
                    return@setOnClickListener
                }
                say("qr_paste", "ok", "chars=${text.length}")
                statusText?.post { statusText?.text = "pockpass A-1: QR pasted, ${text.length} chars\n" }
                Thread { scanGuarded(text) }.start()
                qrPasteBox?.text?.clear()
            }
            // Stage 2: both go into `@id/debug_qr_slot`, which is `gone` in the layout and stays empty in
            // a release build, because nothing here constructs it.
            findViewById<LinearLayout>(R.id.debug_qr_slot)?.let { slot ->
                slot.addView(qrPasteBox)
                slot.addView(qrPasteButton)
                slot.visibility = View.VISIBLE
            }
        }

        // Camera preview — what the user aims the phone by looking at, which is why the layout gives the
        // camera its own weighted half of the window instead of leaving it whatever the text rows did not
        // eat. A TextureView, not a SurfaceView: PockpassTheme sets `windowBackground` to an opaque
        // #0a0e17, and a SurfaceView at its default Z-order is composited *behind* that background, so the
        // feed can be live and still invisible. It sits inside `@id/camera_preview` so the aiming area is
        // visibly a panel while the camera is closed; the container is what carries the weight.
        previewView = findViewById(R.id.preview_view)
        // Every camera2 surface this shell builds comes from the texture this callback hands over, and
        // when the texture goes away the camera closes with it: no session may outlive what it writes to.
        previewView?.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) {
                say("surface", "available", "type=textureview w=$width h=$height")
                previewTexture = texture
                surfaceReady = true
                applyPreviewTransform()
                maybeOpenCamera()
            }

            override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) {
                say("surface", "resized", "w=$width h=$height")
                // A resize is how a rotation reaches this shell, and the crop is fitted to the viewport's
                // ratio, so it is recomputed here rather than left at whatever the last open calculated.
                applyPreviewTransform()
            }

            override fun onSurfaceTextureDestroyed(texture: SurfaceTexture): Boolean {
                say("surface", "destroyed", "type=textureview")
                previewTexture = null
                surfaceReady = false
                // `true` lets the framework release the texture, so anything still holding a Surface over
                // it would now be holding an abandoned one: close the camera before answering.
                closeCamera("surface_destroyed")
                return true
            }

            override fun onSurfaceTextureUpdated(texture: SurfaceTexture) {}
        }

        // Run 14 (product polish): the camera control is a view in `res/layout/activity_main.xml`, not a
        // gesture or an accessibility action alone, because "tap the eye" has to be something a person can
        // see on the screen they are already holding. `updateScanControl` is the only writer of its label
        // and of the aiming frame, so the panel cannot say one thing while `scanRequest` means another.
        cameraToggle = findViewById(R.id.camera_toggle)
        cameraHint = findViewById(R.id.camera_hint)
        scannerFrame = findViewById(R.id.scanner_frame)
        cameraToggle?.setOnClickListener { toggleCamera() }
        updateScanControl()

        // Run 14: Back, hooked where the current Android puts it. `onBackPressed()` is deprecated on the
        // target this shell builds for, and a deprecated hook is one a later Android stops calling — which
        // is how a Back press turns back into "the prompt is unaffected".
        backPressGuard = object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val attempt = BiometricAttempts.current()
                if (attempt != null && !attempt.isTerminal) {
                    val closed = BiometricAttempts.close("back_pressed")
                    // A prompt was standing, and this press ended it. The pairing thread is released by the
                    // same call and refuses at the fill gate; nothing is sent, and the activity stays open
                    // so the person can start again without restarting the app.
                    say(
                        "back_press",
                        "ok",
                        "code=biometric_attempt_closed detail=terminates_open_prompt outcome=$closed " +
                            "exit=false",
                    )
                    statusText?.post {
                        // Run 15: no "scan again" - the fill-gate refusal that follows this press puts
                        // the pairing back, so the screen will say what is actually open. The transient
                        // line only claims the one fact that is true the instant Back is pressed.
                        statusText?.text = "pockpass A-1: fingerprint prompt closed — nothing was sent\n"
                    }
                    return
                }
                // No live prompt is standing: Back means what it has always meant here, and it exits. The log
                // says which of the two cases this was — "no prompt was ever shown" and "the prompt had already
                // been answered" are different claims, and `onDestroy` is what makes the second one terminal.
                say(
                    "back_press",
                    "ok",
                    "detail=no_open_prompt exit=true prompt_outcome=${attempt?.code ?: BiometricAttempt.CODE_AWAITING}",
                )
                isEnabled = false
                onBackPressedDispatcher.onBackPressed()
                isEnabled = true
            }
        }
        onBackPressedDispatcher.addCallback(this, backPressGuard)

        // Load the pinned Unicode label classes table before any QR parsing.
        // Origin.kt refuses to canonicalise an xn-- label without it (D33).
        try {
            val inputStream = assets?.open("unicode-label-classes.tsv")
            if (inputStream != null) {
                val count = pockpass.crypto.Origin.loadLabelClasses(inputStream)
                say("origin_table", "ok", "ranges=$count")
                inputStream.close()
            } else {
                say("origin_table", "warn", "no_asset_file")
            }
        } catch (e: Exception) {
            say("origin_table", "fail", "error=${e.javaClass.simpleName}")
        }
        val resolution = resolveRelay()
        relay = resolution.endpoint
        relayCode = resolution.code
        relayUserMessage = resolution.userMessage
        val endpoint = relay
        if (endpoint == null) {
            // Nothing dialable and no refusal to name: say which, before anything else happens.
            // `debug_build` is on every relay_setting row because it is the value that decides the
            // answer: a release build dials only the saved address and only wss (M2b-3).
            say(
                "relay_setting",
                "fail",
                "code=${resolution.code} message=${safe(resolution.userMessage)} " +
                    "debug_build=${isDebugBuild()}",
            )
            statusText?.post { statusText?.text = "pockpass A-1: ${resolution.userMessage}\n" }
            say("start", "ok", "relay=none configured=false")
        } else {
            // A relay that resolved from stored settings is a configured relay. The gate exists so the
            // shell does not open a camera with nothing to scan into — not so the user has to tap Save
            // again on every launch. Requiring the tap made the camera stay shut after a normal restart,
            // which is what "I have to clear storage before it works" looked like from the outside.
            relayConfigured = true
            say(
                "relay_setting",
                "ok",
                "source=${resolution.source} url=${endpoint.url} tls=${endpoint.secure} " +
                    "debug_build=${isDebugBuild()}",
            )
            say("start", "ok", "relay=${endpoint.hostPort()} tls=${endpoint.secure} configured=true")
        }
        // Test mode: accept QR text via intent extra (skip camera). Debug builds only (D-STORE-1):
        // the harnesses that drive this extra install the debug APK, and a release build must not
        // let an injected intent string skip the camera and drive the scanner.
        if (isDebugBuild()) {
            val testQr = intent.getStringExtra(EXTRA_TEST_QR)
            if (testQr != null) {
                say("test_mode", "ok", "qr_chars=${testQr.length}")
                Thread { scanGuarded(testQr) }.start()
                return
            }
        }
        // Run 15: what the screen opens on is what this phone has actually been configured with. A phone
        // that has never saved a relay address gets the setup panel and nothing else; a phone that has
        // one gets the scanner, with the status line carrying the one thing that is true at launch. The
        // diagnostics block that used to be written here at every launch moved behind a long press on
        // the status line: it is a developer surface, and a person's first screen is not it.
        if (RelaySettings.rawStored(this) == null) {
            showSetupPanel()
        } else {
            showMainScreen()
            statusText?.post {
                statusText?.text = "pockpass A-1: ${getString(R.string.status_initial)}\n"
            }
        }
        // Run 14: the CAMERA permission is asked for when the person asks for the camera - the eye toggle -
        // and never at launch. A shell whose camera is genuinely off has no business opening a permission
        // dialog before being asked, and a dialog at launch made "camera off by default" indistinguishable,
        // from the phone, from "camera on": the only difference the person could see was a preview that was
        // already running. The gate in `toggleCamera` makes the ask and the open the same act.
        if (checkSelfPermission(android.Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            say("camera", "off", "default=true reason=permission_not_asked permission_granted=false")
            return
        }
        cameraPermissionGranted = true
        say("camera", "off", "default=true reason=not_requested permission_granted=true")
        // `surfaceReady` is set only by the texture callback. It used to be set here "to be safe", which
        // let camera2 be asked for a surface that did not exist yet — and the session it built on that
        // handle is what later threw `Surface was abandoned`.
        // No camera open is attempted here on purpose. The gate in `maybeOpenCamera` waits for the
        // texture this activity has not built yet, so the row that decides anything here is a `waiting`
        // row naming what is missing — never a `camera_open` row for a surface that does not exist.
        try {
            maybeOpenCamera()
        } catch (e: Exception) {
            say("camera_open", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
            statusText?.post {
                // Run 15: the relay address lives behind Settings now, so the retry path names that,
                // not a Save button that is no longer on screen by default.
                statusText?.text = "pockpass A-1: camera open failed — check the relay address in Settings, then tap Scan to retry\n"
            }
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<String>,
        results: IntArray,
    ) {
        if (requestCode == REQUEST_CAMERA && results.isNotEmpty()) {
            if (results[0] == PackageManager.PERMISSION_GRANTED) {
                cameraPermissionGranted = true
                scanRequest.ask()
                previewView?.visibility = View.VISIBLE
                updateScanControl()
                say("camera_permission", "granted", "camera_wanted=true asked_by=scan_toggle")
                // The gate decides whether the texture is there yet; guessing here is what produced a
                // camera_open row with no surface behind it.
                maybeOpenCamera()
            } else {
                // A release is an act, and an act that leaves no row is an act nobody can check. `release`
                // returns true only for the call that ended the request, so the row is printed by that call
                // and by no other (§12p.5, measured by `ScanRequestTest`).
                if (scanRequest.release("permission_denied")) {
                    say("scan_request", "released",
                        "reason=permission_denied detail=dialog_refused next=scan_toggle_required")
                }
                // `INVISIBLE`, not `gone`: a gone TextureView has no SurfaceTexture, and the next tap on
                // Scan would then have to wait for the framework to build one before the camera could open.
                previewView?.visibility = View.INVISIBLE
                updateScanControl()
                say("camera_permission", "denied", "camera_wanted=false asked_by=scan_toggle")
                // Permission denied — show a visible message with a settings button.
                val msg = "Camera permission denied.\nTap below to open app settings."
                statusText?.post {
                    statusText?.text = "pockpass A-1: $msg\n"
                }
                // Run 15: the button to open system settings goes into the controls panel, under the
                // Settings row - not next to the relay field. The relay field lives inside the settings
                // section now, and a button inside a closed section is a button nobody can tap. The
                // field keeps one button per launch, which is what the comment below always claimed and
                // the code never enforced: a second denial moves the same button, it does not add one.
                val btn = cameraPermissionSettingsButton ?: MaterialButton(this).apply {
                    text = "Open app settings"
                    setOnClickListener {
                        android.content.Intent(
                            android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.parse("package:$packageName"),
                        ).also { intent -> startActivity(intent) }
                    }
                }.also { cameraPermissionSettingsButton = it }
                val panel = (settingsButton?.parent ?: controlsScroll) as? ViewGroup ?: return
                val idx = settingsButton?.let { panel.indexOfChild(it) } ?: -1
                if (idx >= 0) {
                    panel.removeView(btn)
                    panel.addView(btn, idx + 1)
                } else {
                    panel.addView(btn)
                }
                // Stage 3: and scroll to it. The button is placed on the row the person needs, which is
                // inside the scrolled panel — a fix the person cannot see is not a fix.
                revealControlsRow(btn)
                say("camera_permission", "denied", "grant it in app settings")
            }
        }
    }

    override fun onPause() {
        // Android may kill the process without ever calling onDestroy(), so the camera is released here
        // rather than on a callback that is not guaranteed to arrive. closeCamera also ends the camera
        // thread, which is what makes the reopen below a real reopen instead of posts into a dead looper.
        closeCamera("on_pause")
        // Run 17 (owner field feedback: the autofill bug): this used to be
        // `clearCredential(CredentialScreen.EVENT_ON_PAUSE)`, unconditionally, for every pause - and
        // the autofill picker is an activity of its own, so picking a saved login paused the shell
        // right before the fill was delivered, and the pause cancelled the autofill session, emptied
        // both fields and took them off screen. The fix is a hold ([CredentialHold]): the clear is
        // deferred by [CredentialHold.GRACE_MS]. A resume inside the grace voids it - the pause was a
        // system UI (the picker, the fingerprint prompt), not the person leaving - and a pause that
        // outlives the grace is a real backgrounding, which [schedulePauseCredentialClear] then ends
        // the way today's pause ends it: a standing biometric attempt closed, `clearCredential` with
        // this reason.
        //
        // What this deliberately gives up: the Run 1.13 order cancelled the autofill session before
        // super.onPause() because the framework commits an autofill context when the activity pauses.
        // The hold keeps that context alive across the picker's pause instead - the price of the fill
        // surviving the pick - so a real backgrounding now commits a save offer it used to cancel.
        // The save offer is the provider's own UI and expires with the session; the credential itself
        // is still cleared at the grace, on send, on failure and on expiry, exactly as before.
        val deadline = credentialHold.onPause(android.os.SystemClock.elapsedRealtime())
        schedulePauseCredentialClear(deadline)
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        // Run 17: the person is back. A pause pending inside the grace was a system UI - the autofill
        // picker, the fingerprint prompt - and its deferred clear is void; the fields keep whatever
        // the fill or the hand put in them. A clear that already ran (the grace elapsed while away)
        // is not resurrected: the hold says so, and nothing re-arms here.
        cancelPauseCredentialClear()
        credentialHold.onResume()
        // Run 14: the scanner panel is redrawn from the state the camera gate is actually using, so a resume
        // cannot leave a "Stop scanning" label over a camera that paused itself shut.
        updateScanControl()
        // Unconditional: `maybeOpenCamera` names whatever is still missing, so a resume that cannot open
        // the camera leaves a row saying why instead of doing nothing. With the Scan control untouched that
        // row is `missing=scan_toggle`, and no device is opened.
        maybeOpenCamera()
    }

    /**
     * Run 17: arm the deferred pause clear at the deadline [CredentialHold.onPause] returned. The
     * runnable re-reads the hold at fire time rather than clearing on schedule alone: a resume inside
     * the grace cancels this runnable AND voids the hold's pause, so a runnable that outlives its
     * cancel - already in the queue at the same instant - clears nothing.
     *
     * The clock is [android.os.SystemClock.elapsedRealtime], the monotonic one: a wall-clock jump
     * (NTP, the person setting the time) must not be able to move the deadline of a clear that ends
     * a live credential.
     */
    private fun schedulePauseCredentialClear(deadlineMs: Long) {
        cancelPauseCredentialClear()
        val runnable = Runnable {
            pauseCredentialClear = null
            if (!credentialHold.isClearDue(android.os.SystemClock.elapsedRealtime())) return@Runnable
            // The grace is over: this pause was a real backgrounding, and the two acts today's pause
            // used to do immediately happen here - a standing biometric attempt is closed (the Run 14
            // rule; its own 20 s prompt timeout will usually have made it terminal by now), and the
            // credential ends the way every end ends it.
            BiometricAttempts.close("on_pause")?.let {
                say("biometric_attempt", "closed", "reason=on_pause code=$it next=fill_gate_refuses")
            }
            clearCredential(CredentialScreen.EVENT_ON_PAUSE)
        }
        pauseCredentialClear = runnable
        val delayMs = (deadlineMs - android.os.SystemClock.elapsedRealtime()).coerceAtLeast(0L)
        pauseCredentialClearHandler.postDelayed(runnable, delayMs)
    }

    /** Run 17: void the pending pause clear. The resume path and [onDestroy] call this. */
    private fun cancelPauseCredentialClear() {
        pauseCredentialClear?.let { pauseCredentialClearHandler.removeCallbacks(it) }
        pauseCredentialClear = null
    }

    override fun onDestroy() {
        // Run 17: the deferred pause clear dies with the activity - `clearCredential` below ends the
        // credential now, and a runnable that outlives the activity would clear a shell that is gone.
        cancelPauseCredentialClear()
        // Run 14: same rule as `onPause`, one stage later. An attempt that outlives the activity which
        // started it has no window left to be answered in.
        BiometricAttempts.close("activity_destroyed")?.let {
            say("biometric_attempt", "closed", "reason=activity_destroyed code=$it next=fill_gate_refuses")
        }
        closeCamera("activity_destroyed")
        // M2b-4 / M2b-7: a pairing waiting on an answer it will never get is released, and the answer it
        // never got is "nobody answered", not "the activity closed quietly". The credential goes with the
        // activity: a shell that is gone must not be the thing still holding a password.
        approvalLatch?.countDown()
        clearCredential("activity_destroyed")
        super.onDestroy()
    }

    // --- camera ---------------------------------------------------------------

    /**
     * Release everything camera2 handed us, and clear the flags that gate the next open. A `cameraDevice`
     * left pointing at a closed device locks out every later attempt (`cameraDevice == null` is the gate),
     * which is a large part of why this shell used to need "clear storage" before it worked again.
     */
    private fun closeCamera(reason: String) {
        val session = captureSession
        val device = cameraDevice
        val reader = imageReader
        val surface = previewSurface
        val thread = cameraThread
        captureSession = null
        cameraDevice = null
        imageReader = null
        previewSurface = null
        cameraThread = null
        cameraOpening = false
        frameTaken = false
        try { session?.close() } catch (e: Exception) {
            say("camera_close", "fail", "what=session error=${e.javaClass.simpleName} reason=$reason")
        }
        // The preview Surface wraps the TextureView's texture. Released after the session that used it is
        // closed, and never kept: the next session builds its own from the live texture.
        try { surface?.release() } catch (e: Exception) {
            say("camera_close", "fail", "what=surface error=${e.javaClass.simpleName} reason=$reason")
        }
        try { device?.close() } catch (e: Exception) {
            say("camera_close", "fail", "what=device error=${e.javaClass.simpleName} reason=$reason")
        }
        // A leaked ImageReader stays a producer on the camera after the session that fed it is gone.
        try { reader?.close() } catch (e: Exception) {
            say("camera_close", "fail", "what=reader error=${e.javaClass.simpleName} reason=$reason")
        }
        // quitSafely() ends the looper, so nothing may post to it again: the next open builds a fresh
        // thread rather than posting frame callbacks into a dead one (which is frames silently never
        // arriving again after a pause, with no error anywhere in the log).
        try { thread?.quitSafely() } catch (e: Exception) {
            say("camera_close", "fail", "what=thread error=${e.javaClass.simpleName} reason=$reason")
        }
        // Run 14 §12p.5: a close is also an answer to "did this person ask for a camera?". The closes the
        // camera caused itself keep the request standing, because [scheduleReopen] has a budget to spend on
        // someone still aiming at the same code. Every other close ends it - `on_pause` and
        // `activity_destroyed` first among them, which is what makes a return from Home show *Scan* with a
        // shut camera instead of a feed that came back on its own. It goes before the viewport is put away,
        // so the label and the hint describe the camera that is actually gone.
        if (scanRequest.closeEndsRequest(reason) && scanRequest.release(reason)) {
            say("scan_request", "released", "reason=$reason detail=camera_closed next=scan_toggle_required")
        }
        // Run 14: the viewport follows the state, so "off" is visible and not a black box with a live feed
        // behind it. The exception is a reopen the person is still waiting for: the request is standing and
        // the panel stays up while [scheduleReopen] works through its budget, because a scanner that
        // blinks out mid-retry reads as a broken app.
        if (!scanRequest.isActive()) {
            previewView?.post { previewView?.visibility = View.INVISIBLE }
            updateScanControl()
        }
        say("camera_close", "ok", "reason=$reason session=${session != null} device=${device != null}")
    }

    /** Close camera resources when the user clears the relay config. */
    private fun closeCameraForReconfigure() = closeCamera("relay_cleared")

    /**
     * Run 14: the camera on/off control, and the only thing in this shell that turns a camera on.
     *
     * The permission and this act are deliberately kept apart. A granted CAMERA permission is a fact about
     * what the OS allows; `scanRequest` is a fact about what the person asked for, and
     * [maybeOpenCamera] refuses on the second before it looks at the first. So the first tap here on a
     * fresh install is the one place this app asks for CAMERA — the ask and the open are the same act,
     * which is what a permission review looks for and what a person can actually follow.
     *
     * An `INVISIBLE` TextureView creates no SurfaceTexture, so the view is made visible before the open is
     * attempted: with the order reversed, the gate would refuse on a missing surface and the first tap
     * would appear to do nothing.
     */
    private fun toggleCamera() {
        if (scanRequest.isActive()) {
            // The row belongs to the act that ended the request. `closeCamera` prints one too, but only while
            // a request is still standing: a release here that printed nothing put §12p.5's Stop claim in the
            // state and out of the log, which is what an emulator reading then had to report as a missing row.
            if (scanRequest.release("scan_toggle_off")) {
                say("scan_request", "released",
                    "reason=scan_toggle_off detail=toggle_press next=scan_toggle_required")
            }
            closeCamera("scan_toggle_off")
            updateScanControl()
            say("camera_toggle", "off", "source=user_button permission_granted=$cameraPermissionGranted")
            statusText?.post { statusText?.text = "pockpass A-1: camera off — tap Scan to scan a code\n" }
            return
        }
        if (checkSelfPermission(android.Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            say("camera_toggle", "ask", "source=user_button reason=permission_not_granted asked_by=scan_toggle")
            requestPermissions(arrayOf(android.Manifest.permission.CAMERA), REQUEST_CAMERA)
            return
        }
        cameraPermissionGranted = true
        scanRequest.ask()
        previewView?.visibility = View.VISIBLE
        updateScanControl()
        say("camera_toggle", "on", "source=user_button permission_granted=true")
        statusText?.post { statusText?.text = "pockpass A-1: camera on — point at a Pockpass QR\n" }
        maybeOpenCamera()
    }

    /**
     * The one writer of the scanner panel's wording, so the label, the aiming frame and the "camera off"
     * line can never disagree with the state the camera gate is actually using.
     */
    private fun updateScanControl() {
        val wanted = scanRequest.isActive()
        val label = getString(if (wanted) R.string.scan_toggle_on else R.string.scan_toggle_off)
        cameraToggle?.post {
            cameraToggle?.text = label
            cameraHint?.visibility = if (wanted) View.GONE else View.VISIBLE
            scannerFrame?.visibility = if (wanted) View.VISIBLE else View.GONE
        }
    }

    /**
     * Fit the camera's feed to the viewport by cropping, not by stretching.
     *
     * The texture is drawn across the view's bounds by default, so the distortion a person sees is the
     * difference between the buffer's ratio and the viewport's. Scaling the drawn content about its centre
     * undoes that distortion, and the excess is clipped by the view: the whole viewport is filled, the
     * feed keeps its shape, and the part that falls outside is the part of the room around the centre —
     * which is where a person aims a code anyway.
     */
    private fun applyPreviewTransform() {
        val view = previewView ?: return
        // The transform is a view property, and the two callers of this function are the main thread (the
        // texture callbacks) and the camera thread (after `setDefaultBufferSize`). Posting means both reach
        // the view the way Android requires rather than racing it.
        view.post {
            val size = previewBufferSize ?: return@post
            val viewWidth = view.width
            val viewHeight = view.height
            if (viewWidth <= 0 || viewHeight <= 0 || size.width <= 0 || size.height <= 0) return@post
            // The buffer is in the sensor's natural orientation, and an unlocked activity can be held
            // landscape, where the texture is drawn rotated. Fitting the ratio the person is looking at
            // means swapping the buffer's own ratio in that case, rather than the one the sensor reported.
            val landscape =
                resources.configuration.orientation == android.content.res.Configuration.ORIENTATION_LANDSCAPE
            val bufferAspect =
                if (landscape) size.height.toFloat() / size.width else size.width.toFloat() / size.height
            val viewAspect = viewWidth.toFloat() / viewHeight
            val scaleX: Float
            val scaleY: Float
            if (bufferAspect > viewAspect) {
                scaleX = bufferAspect / viewAspect
                scaleY = 1f
            } else {
                scaleX = 1f
                scaleY = viewAspect / bufferAspect
            }
            val matrix = android.graphics.Matrix()
            matrix.setScale(scaleX, scaleY, viewWidth / 2f, viewHeight / 2f)
            view.setTransform(matrix)
            say(
                "camera_fit",
                "ok",
                "buffer=${size.width}x${size.height} viewport=${viewWidth}x$viewHeight landscape=$landscape " +
                    "crop=centre",
            )
        }
    }

    /**
     * Open the camera only when each prerequisite is something this shell observed: the person asked for the
     * scan, the texture exists, CAMERA is granted, and the user saved a relay address. Every unmet
     * prerequisite is named in the log, because "the camera did not start" and "the camera was asked before
     * its surface existed" are different failures and only one of them is the camera's fault.
     */
    private fun maybeOpenCamera() {
        if (cameraOpening || cameraDevice != null) return
        val missing = ArrayList<String>()
        // Run 14 first in the list, because it is the one prerequisite that is a person's decision rather
        // than a fact about the phone: with the scan control untouched this row is what a launch prints,
        // and `camera_open` never appears anywhere in the log.
        if (!scanRequest.isActive()) missing.add("scan_toggle")
        if (!surfaceReady || previewTexture == null) missing.add("surface")
        if (!cameraPermissionGranted) missing.add("permission")
        if (!relayConfigured) missing.add("relay")
        if (missing.isNotEmpty()) {
            say("camera_gate", "waiting", "missing=${missing.joinToString(",")} attempts_left=$reopenBudget")
            return
        }
        cameraOpening = true
        Thread { openCameraAttempt() }.start()
    }

    /**
     * Bounded open. After a swipe-off the camera service can still be holding the device for a moment,
     * and the old single attempt gave up in silence — the user's report was "it crashes and then I have
     * to clear storage". Retrying a few times, with the camera fully closed between attempts, is what
     * makes a relaunch work on its own.
     */
    private fun openCameraAttempt() {
        for (attempt in 1..MAX_OPEN_ATTEMPTS) {
            if (openCamera(attempt)) return
            closeCamera("open_failed_attempt=$attempt")
            if (!surfaceReady || previewTexture == null || isFinishing || isDestroyed) {
                // Nothing to open against. The texture callback will call this back when there is.
                cameraOpening = false
                return
            }
            try {
                Thread.sleep(600L * attempt)
            } catch (e: InterruptedException) {
                cameraOpening = false
                return
            }
        }
        cameraOpening = false
        say("camera_open", "fail", "detail=retries_exhausted attempts=$MAX_OPEN_ATTEMPTS last_error=$lastCameraError")
        // Run 14 §12p.2: nothing is open, so nothing on the screen may claim otherwise. A request left
        // standing here is a scanner drawn with an aiming frame, a *Stop scanning* label and no feed behind
        // any of it — the panel describing a camera the camera service refused. Ending the request puts the
        // control back to *Scan*, which is the one thing in this shell that can try again.
        if (scanRequest.release("retries_exhausted")) {
            say("scan_request", "released", "reason=retries_exhausted detail=open_failed next=scan_toggle_required")
        }
        updateScanControl()
        statusText?.post {
            statusText?.text = "pockpass A-1: camera did not start — close the app and reopen it\n"
        }
    }

    private fun openCamera(attempt: Int): Boolean {
        val texture = previewTexture ?: run {
            say("camera_open", "fail", "error=no_preview_texture attempt=$attempt")
            return false
        }
        val manager = getSystemService(Context.CAMERA_SERVICE) as CameraManager
        val ids = manager.cameraIdList
        val cameraId = ids.firstOrNull {
            manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) ==
                CameraCharacteristics.LENS_FACING_BACK
        } ?: ids.firstOrNull()
        if (cameraId == null) {
            say("camera_open", "fail", "error=no_camera_id attempt=$attempt")
            statusText?.post { statusText?.text = "pockpass A-1: No camera available.\n" }
            return false
        }
        val map = manager.getCameraCharacteristics(cameraId)
            .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
        val supported = map?.outputFormats?.toList() ?: emptyList()
        val jpegSupported = supported.any { it == ImageFormat.JPEG }
        val format = if (jpegSupported) ImageFormat.JPEG else ImageFormat.YUV_420_888
        val size = map?.getOutputSizes(format)
            ?.filter { it.width in 320..2048 && it.height in 240..2048 }
            ?.maxByOrNull { it.width.toLong() * it.height.toLong() }
            ?: android.util.Size(640, 480)
        // The texture's default buffer is the view's size, which is not a size the camera produces. A
        // buffer the camera never emits is a preview that configures and then shows nothing.
        val previewSize = map?.getOutputSizes(SurfaceTexture::class.java)
            ?.filter { it.width in 320..2048 && it.height in 240..2048 }
            ?.maxByOrNull { it.width.toLong() * it.height.toLong() }
            ?: size
        texture.setDefaultBufferSize(previewSize.width, previewSize.height)
        // Run 14: remembered so the preview can be cropped to the viewport instead of stretched into it.
        previewBufferSize = previewSize
        applyPreviewTransform()
        // Built here, used by exactly one session, released by closeCamera. A Surface obtained earlier (a
        // SurfaceHolder's, say) is a handle to whatever surface existed at the time it was taken.
        val surface = Surface(texture)
        if (!surface.isValid) {
            say("camera_open", "fail", "error=surface_invalid attempt=$attempt")
            surface.release()
            return false
        }
        previewSurface = surface
        say(
            "camera_open",
            "attempt",
            "id=$cameraId format=${formatName(format)} jpeg_supported=$jpegSupported " +
                "reader=${size.width}x${size.height} preview=${previewSize.width}x${previewSize.height} " +
                "attempt=$attempt",
        )
        cameraThread = HandlerThread("pockpass-a1-camera").apply {
            // A throw on this thread is a FATAL EXCEPTION unless this handler takes it. The crash this
            // shell had (`Surface was abandoned` inside `onOpened`) came from exactly here.
            setUncaughtExceptionHandler { _, error ->
                say(
                    "camera_thread_error",
                    "fail",
                    "error=${error.javaClass.simpleName} message=${safe(error.message)}",
                )
            }
        }.also { it.start() }
        val handler = android.os.Handler(cameraThread!!.looper)
        // ImageReader for QR frame capture (decoupled from preview display).
        imageReader = ImageReader.newInstance(size.width, size.height, format, 2)
        imageReader?.setOnImageAvailableListener({ reader ->
            val image = reader.acquireLatestImage()
            if (image == null) {
                return@setOnImageAvailableListener
            }
            // M2b-8: while a pairing is open and waiting for the person to fill the fields in, the preview
            // stays live but no further code is handed to a pairing. Without this, the QR still sitting in
            // front of the camera decodes again a second later and every frame after it is a refusal row.
            if (pairingSequence.isPending) {
                image.close()
                if (!pairingHoldLogged) {
                    pairingHoldLogged = true
                    say("qr_scan", "ignored", "reason=pairing_pending next=send_or_clear_credential")
                }
                return@setOnImageAvailableListener
            }
            if (frameTaken) {
                image.close()
                return@setOnImageAvailableListener
            }
            frameTaken = true
            try {
                onFrame(image, format)
            } catch (e: Exception) {
                say("frame", "fail", "error=${e.javaClass.simpleName}")
            } finally {
                image.close()
            }
        }, handler)
        return try {
            manager.openCamera(cameraId, object : CameraDevice.StateCallback() {
                override fun onOpened(device: CameraDevice) {
                    cameraDevice = device
                    cameraOpening = false
                    say("camera_device", "opened", "id=${device.id}")
                    startPreview(device, surface, handler)
                }

                override fun onDisconnected(device: CameraDevice) {
                    say("camera_disconnected", "fail", "id=${device.id}")
                    closeCamera("camera_disconnected")
                    scheduleReopen("camera_disconnected")
                }

                override fun onError(device: CameraDevice, error: Int) {
                    // 1=CAMERA_IN_USE 2=MAX_CAMERAS_IN_USE 3=CAMERA_DISABLED 4=CAMERA_DEVICE 5=CAMERA_SERVICE.
                    lastCameraError = error
                    say("camera_error", "fail", "id=${device.id} error=$error")
                    closeCamera("camera_error=$error")
                    statusText?.post {
                        statusText?.text = "pockpass A-1: camera error $error — another app may still hold it\n"
                    }
                    scheduleReopen("camera_error=$error")
                }
            }, handler)
            // `openCamera` is asynchronous: this says the request was accepted, not that a preview exists.
            // `camera_preview ok` is the row that says the user can see the camera.
            true
        } catch (e: Exception) {
            lastCameraError = -1
            say("camera_open", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)} attempt=$attempt")
            false
        }
    }

    /** Retry from a camera2 callback, on the main thread, while the retry budget lasts. */
    private fun scheduleReopen(reason: String) {
        if (isFinishing || isDestroyed) return
        // Run 14: a reopen is only ever for a scan the person asked for and this shell had not finished
        // starting. Reopening after `qr_decoded`, `scan_toggle_off` or `on_pause` is what made a camera that
        // was supposed to be off come back by itself.
        if (!scanRequest.isActive()) {
            say("camera_reopen", "skipped", "reason=$reason detail=scan_toggle_off")
            return
        }
        if (reopenBudget <= 0) {
            say("camera_reopen", "fail", "detail=budget_exhausted reason=$reason")
            statusText?.post { statusText?.text = "pockpass A-1: camera unavailable — close the app and reopen it\n" }
            return
        }
        reopenBudget -= 1
        say("camera_reopen", "scheduled", "reason=$reason attempts_left=$reopenBudget")
        android.os.Handler(mainLooper).postDelayed({
            if (!isFinishing && !isDestroyed) maybeOpenCamera()
        }, REOPEN_DELAY_MS)
    }

    private fun startPreview(device: CameraDevice, surface: Surface, handler: android.os.Handler) {
        val reader = imageReader ?: run {
            say("camera_session", "fail", "error=no_image_reader")
            return
        }
        if (!surface.isValid) {
            say("camera_session", "fail", "error=surface_abandoned")
            return
        }
        @Suppress("DEPRECATION")
        try {
            device.createCaptureSession(
                listOf(surface, reader.surface),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(session: CameraCaptureSession) {
                        captureSession = session
                        try {
                            val request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                            request.addTarget(surface)
                            request.addTarget(reader.surface)
                            session.setRepeatingRequest(request.build(), null, handler)
                            say("camera_preview", "ok", "repeating_request=1 waiting_for_frame=1")
                            statusText?.post {
                                statusText?.text = statusText?.text?.toString()?.trimEnd() + "\npockpass A-1: camera active — point at a Pockpass QR\n"
                            }
                        } catch (e: Exception) {
                            say("camera_preview", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
                            statusText?.post {
                                statusText?.text = "pockpass A-1: Preview start failed — see logcat.\n"
                            }
                        }
                    }

                    override fun onConfigureFailed(session: CameraCaptureSession) {
                        say("camera_session", "fail", "error=configure_failed")
                        statusText?.post {
                            statusText?.text = "pockpass A-1: Camera configuration failed.\n"
                        }
                    }
                },
                handler,
            )
        } catch (e: Exception) {
            // `IllegalArgumentException: Surface was abandoned` arrived here as an uncaught throw on the
            // camera thread, which ended the process. It is a logged failure now.
            say("camera_session", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
            closeCamera("session_throw")
            scheduleReopen("session_throw")
        }
    }

    private fun onFrame(image: Image, format: Int) {
        val source = luminanceSource(image, format)
            ?: run {
                say("frame", "fail", "error=no_luminance_source")
                return
            }
        say(
            "frame",
            "ok",
            "width=${image.width} height=${image.height} format=${formatName(format)} " +
                "timestamp_ns=${image.timestamp}",
        )
        val hints = HashMap<DecodeHintType, Any>()
        hints[DecodeHintType.TRY_HARDER] = true
        hints[DecodeHintType.CHARACTER_SET] = "UTF-8"
        val text = try {
            MultiFormatReader().apply { setHints(hints) }.decode(BinaryBitmap(HybridBinarizer(source))).text
        } catch (e: Exception) {
            say("qr_scan", "fail", "decoder=zxing error=${e.javaClass.simpleName}")
            statusText?.post { statusText?.text = "pockpass A-1: no pockpass QR in the frame\n" }
            frameTaken = false // try again next frame
            return
        }
        statusText?.post {
            statusText?.text = "pockpass A-1: QR decoded, ${text.length} characters\n"
        }
        Thread { scanGuarded(text) }.start()
    }

    /**zxing core takes an int[] of 0xRRGGBB pixels; a grayscale frame is enough to binarise. */
    private fun luminanceSource(image: Image, format: Int): RGBLuminanceSource? {
        if (format == ImageFormat.YUV_420_888) {
            val plane = image.planes[0]
            val stride = plane.rowStride
            val gray = ByteArray(image.width * image.height)
            for (row in 0 until image.height) {
                val buffer = plane.buffer
                buffer.position(row * stride)
                val line = ByteArray(image.width)
                buffer.get(line)
                line.copyInto(gray, row * image.width)
            }
            val pixels = IntArray(gray.size)
            for (i in gray.indices) {
                val y = gray[i].toInt() and 0xff
                pixels[i] = (y shl 16) or (y shl 8) or y
            }
            return RGBLuminanceSource(image.width, image.height, pixels)
        }
        val buffer = image.planes[0].buffer
        val jpeg = ByteArray(buffer.remaining())
        buffer.get(jpeg)
        val bitmap = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size) ?: return null
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        val source = RGBLuminanceSource(bitmap.width, bitmap.height, pixels)
        bitmap.recycle()
        return source
    }

    // --- pairing --------------------------------------------------------------

    /**
     * openPairing() runs on its own thread, so a throw inside it is not a pairing failure: it is a thread
     * that ends with no log row saying anything happened. The thread is wrapped for that reason. An
     * unexpected throw is reported as the failure it is, and any pairing it had half-opened goes with it.
     *
     * frameTaken is reset in a finally block so the camera keeps scanning after any outcome — success,
     * failure, or crash — enabling a second scan without restarting the app.
     */
    private fun scanGuarded(text: String) {
        try {
            openPairing(text)
        } catch (e: Throwable) {
            say("pairing_open", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
            statusText?.post { statusText?.text = "pockpass A-1: pairing failed, see logcat\n" }
            pairingSequence.clear()
            pendingInfo = null
            clearCredential("scan_threw_" + e.javaClass.simpleName)
        } finally {
            frameTaken = false // allow next QR scan regardless of outcome
        }
    }

    /**
     * Act one of M2b-8: a code in front of the camera opens a pairing and stops there. Nothing is
     * generated, sealed, or sent from this function; the credential is made in sendCredential(), which
     * only the Send button runs.
     */
    private fun openPairing(text: String) {
        val allowHttp = false // §7.4: the phone never opts in to an http origin. Frozen posture.
        val now = System.currentTimeMillis() / 1000L
        val opened = pairingSequence.open(text, now)
        if (!opened.allowed) {
            // The parser's refusals keep their own names (§4.8 step 8 expiry_window, §6.2(d)
            // relay_endpoint_not_permitted, origin_not_canonical), and so does the shell's own:
            // pairing_pending and pairing_qr_already_used, which are the two ways a scan is not a new pairing.
            say("pairing_open", "fail", "code=${opened.code} chars=${text.length}")
            statusText?.post { statusText?.text = "pockpass A-1: ${opened.userMessage}\n" }
            return
        }
        val payload = opened.payload ?: run {
            say("pairing_open", "fail", "code=open_without_payload")
            return
        }
        pairingHoldLogged = false
        // Run 15: a fresh scan owns the status line again; any hold a refusal left does not outlive it.
        countdownStatusHoldUntilMs = 0L
        say("qr_scan", "ok", "decoder=zxing chars=${text.length} allow_http=$allowHttp")
        say(
            "qr_parse",
            "ok",
            "session_id_prefix=${payload.sessionIdHex.take(12)} origin=${payload.origin} " +
                "expiry=${payload.expiryUnix} skew_seconds=${payload.expiryUnix - now}",
        )
        val info = try {
            Info.fromQr(payload)
        } catch (e: Exception) {
            say("info_build", "fail", "code=${rejectionCode(e)}")
            pairingSequence.clear()
            return
        }
        // The info string is the HPKE binding of the pairing origin (§4.3): built here, at the scan, so a
        // pairing that can never be bound is refused before the person spends their typing window on it.
        say(
            "info_build",
            "ok",
            "info_bytes=${info.size} info_sha256_prefix=${hexOf(Bytes.sha256(info)).take(12)}",
        )
        pendingInfo = info
        pendingOrigin = payload.origin
        say(
            "pairing_open",
            "ok",
            "code=${opened.code} origin=${payload.origin} session_id_prefix=${payload.sessionIdHex.take(12)} " +
                "seconds_to_send=${opened.payload?.let { pairingSequence.secondsRemaining(now) } ?: 0} " +
                "next=fill_fields_then_send",
        )
        // The fields and the Send button appear together: this is the moment they are for.
        //
        // Run 1.13: they also come back into the autofill structure here, because the previous pairing may
        // have left them in READ_ONLY. The row states what the two fields are on the device — hints, input
        // types, whether the OS treats them as autofillable, and which provider is enabled for this user.
        usernameField?.post {
            val ready = applyCredentialFieldMode(CredentialScreen.Mode.ENTRY)
            val specs = CredentialScreen.fields(CredentialScreen.Mode.ENTRY)
            usernameField?.visibility = View.VISIBLE
            passwordField?.visibility = View.VISIBLE
            // Run 17: the fields are live for a credential from here - a picker can fill them, a hand
            // can type into them - so a pause must not end this state inside the grace.
            credentialHold.credentialBecameLive()
            say(
                "autofill_mode",
                "ok",
                "code=autofill_entry fields=$ready " +
                    "hints=${specs.joinToString(separator = ",") { it.autofillHint }} " +
                    "input_types=${specs.joinToString(separator = ",") { it.inputType }} " +
                    "autofill=${specs.first().autofill} service=${autofillServiceName()}",
            )
        }
        sendCredentialButton?.post { sendCredentialButton?.visibility = View.VISIBLE }
        // Stage 3: the two fields and the Send button appeared inside a panel roughly a quarter of the
        // window tall, below the relay rows. Bring them into view: this is the moment they are for, and a
        // row that is off-screen is indistinguishable from a row that was never added.
        revealControlsRow(usernameField)
        startPairingCountdown()
        // Run 14 (product polish): a successful scan is the end of the scan. The device, the session, the
        // image reader and the capture thread are released here instead of left running, because after a
        // code has been read the only further use of the feed is to read that same code again (the sequence
        // refuses it under §4.5 `pairing_qr_already_used`) while the sensor and the battery keep being spent.
        // The scan request goes false with it: the next scan is something the person does with the Scan
        // control, not something this shell resumes on its own. The close is guarded because a QR can also
        // arrive from the debug paste box, where nothing was ever open and a `camera_close` row would be a
        // row about a camera this pairing never touched.
        if (scanRequest.release("qr_decoded")) {
            say("scan_request", "released",
                "reason=qr_decoded detail=qr_read next=scan_toggle_required")
        }
        if (cameraDevice != null || captureSession != null) {
            // `openPairing` runs on the scan worker thread, and `closeCamera` ends that thread's looper.
            // Closing from here would quit the looper a frame callback is still standing in, so the release
            // is handed to the main looper, which owns neither.
            android.os.Handler(mainLooper).post { closeCamera("qr_decoded") }
        }
    }

    /**
     * The typing window a pairing gets is the QR's own TTL (§4.8), and a window nobody can see is a window
     * that ends in a surprise. The label is rewritten once a second on the UI thread; the log gets a row
     * when the window closes, not one per tick. When it reaches zero the pairing is left as it is — open,
     * unsendable — until the next scan or a Clear, so the refusal a person sees is the same refusal a tap
     * would have got.
     */
    private fun startPairingCountdown() {
        countdownHandler.removeCallbacksAndMessages(null)
        val origin = pendingOrigin ?: "the site"
        // Stage 3: the window, drawn. The bar's length is the TTL the QR carried at the scan — the same
        // `expiryUnix` the gate counts down — and the filled part is what is left of it, so the bar empties
        // at the rate the status line counts. It reads the pairing, it decides nothing: the deadline is
        // still asked about by `sendDecision`, at the moment of use.
        val total = pairingSequence.pending?.let { payload ->
            payload.expiryUnix - (System.currentTimeMillis() / 1000L)
        } ?: 0L
        // `post` because a scan finishes on the pairing thread, and this is a view. The tick it hands to the
        // handler runs on the UI thread, so the ticks below need no such wrapping.
        pairingProgress?.post {
            pairingProgress?.max = total.coerceAtLeast(1L).toInt()
            pairingProgress?.setProgressCompat(total.coerceAtLeast(1L).toInt(), false)
            pairingProgress?.visibility = View.VISIBLE
        }
        val tick = object : Runnable {
            override fun run() {
                if (!pairingSequence.isPending) {
                    return
                }
                val remaining = pairingSequence.secondsRemaining(System.currentTimeMillis() / 1000L)
                if (remaining <= 0L) {
                    say(
                        "pairing_expiry",
                        "warn",
                        "code=${PairingSequence.CODE_EXPIRED} reason=countdown_reached_zero next=scan_new_qr",
                    )
                    // Run 1.13: an expiry is an end of the credential. Whatever was typed into the two
                    // fields is cleared, and the autofill context the typing created is cancelled, so an
                    // expired pairing does not leave a username and password sitting in savable fields.
                    // The pairing is released with it: its own TTL is spent, it can no longer be sent, and
                    // an open-but-dead pairing would otherwise refuse the next scan with "a pairing is
                    // already open" - which is exactly what the line on the screen tells the person to do.
                    pairingSequence.clear()
                    clearCredential(CredentialScreen.EVENT_PAIRING_EXPIRED)
                    statusText?.text =
                        "pockpass A-1: pairing expired: scan a new QR from the extension popup\n"
                    return
                }
                // Run 15: held back while a refusal message still needs the line (see the field).
                if (System.currentTimeMillis() >= countdownStatusHoldUntilMs) {
                    statusText?.text =
                        "pockpass A-1: pairing open for $origin — enter the username and password, then tap " +
                            "Send credential. Expires in ${remaining}s.\n"
                }
                // Stage 3: the same second, drawn. Animated, so a tick reads as the bar losing ground
                // rather than as a redraw.
                pairingProgress?.setProgressCompat(remaining.toInt(), true)
                countdownHandler.postDelayed(this, COUNTDOWN_TICK_MS)
            }
        }
        countdownTick = tick
        countdownHandler.post(tick)
    }

    /** Stops the ticker and forgets the origin it was naming. Safe to call when nothing is running. */
    private fun stopPairingCountdown(reason: String) {
        countdownTick?.let { countdownHandler.removeCallbacks(it) }
        countdownTick = null
        pendingOrigin = null
        // Stage 3: no running countdown, so no bar. A window nobody is counting is not a window on screen.
        pairingProgress?.post { pairingProgress?.visibility = View.GONE }
        if (pairingSequence.isPending) {
            say("pairing_countdown", "ok", "code=countdown_stopped reason=$reason pairing_still_open=true")
        }
    }

    /**
     * Stage 3: bring the row that needs an answer to where the eyes already are. The rows a pairing asks
     * about — the two answers of an approval, the two fields and the Send — live inside `@id/controls_scroll`,
     * which on a phone window is a panel about a quarter of the screen tall. Without this, a prompt can
     * arrive already scrolled past, which looks identical to a prompt that never arrived. Scroll requests
     * are posted: a row that was just made visible has no position until the layout pass that follows.
     */
    private fun revealControlsRow(row: View?) {
        val scroll = controlsScroll ?: return
        val target = row ?: return
        scroll.post {
            if (target.visibility != View.VISIBLE) {
                return@post
            }
            val content = scroll.getChildAt(0) ?: return@post
            val offset = offsetInAncestor(target, content)
            if (offset >= 0) {
                scroll.smoothScrollTo(0, offset.coerceAtLeast(0))
            }
        }
    }

    /**
     * The top of [view] measured in [ancestor]'s coordinates, or -1 when it is not inside it. Needed
     * because the rows are not all direct children of the panel: the two credential fields sit inside
     * `@id/credential_fields`, so a field's own `top` is relative to that container, not to the scrollable
     * content, and scrolling to it would jump to the wrong place.
     */
    private fun offsetInAncestor(view: View, ancestor: View): Int {
        var total = 0
        var current: View? = view
        while (current != null && current !== ancestor) {
            total += current.top
            current = current.parent as? View
        }
        return if (current === ancestor) total else -1
    }

    /**
     * Stage 3: insets. `PockpassTheme` sets `windowFullscreen`, which is the right trade for a screen whose
     * top half is a camera you aim by hand, but a fullscreen window is also a window that will happily draw
     * its first row under a display cutout and its last row under the navigation bar. So the root view pads
     * itself with the system bars and the cutout, and nothing else about the screen moves. The padding goes
     * on the root rather than on each row because the alternative is a row that scrolls out from under a
     * cutout in the middle of the panel.
     *
     * `fitsSystemWindows` is deliberately left alone: taking the insets here is what makes the numbers
     * ours, and a listener that does not consume them keeps the camera half free to use every pixel it is
     * given.
     */
    private fun applyWindowInsets() {
        val root = findViewById<View>(R.id.main_root) ?: return
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        ViewCompat.requestApplyInsets(root)
    }

    /** Taps run on the UI thread, and reading an EditText belongs there. The pairing itself runs off it. */
    private fun sendCredential() {
        val typedUsername = usernameField?.text?.toString() ?: ""
        val typedPassword = passwordField?.text?.toString() ?: ""
        if (sendInFlight) {
            say("pairing_send", "denied", "code=send_in_flight")
            return
        }
        sendInFlight = true
        Thread { sendGuarded(typedUsername, typedPassword) }.start()
    }

    private fun sendGuarded(typedUsername: String, typedPassword: String) {
        try {
            sendCredentialNow(typedUsername, typedPassword)
        } catch (e: Throwable) {
            say("pairing", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
            statusText?.post { statusText?.text = "pockpass A-1: pairing failed, see logcat\n" }
            pairingSequence.clear()
            pendingInfo = null
            clearCredential("send_threw_" + e.javaClass.simpleName)
        } finally {
            sendInFlight = false
        }
    }

    /**
     * Act two of M2b-8: the credential the person asked for, sealed and sent for the origin that was
     * scanned. The expiry the QR carries is asked about again here (§4.8), and every refusal in this path
     * is the sequence's own decision, recorded under `pairing_send`.
     */
    private fun sendCredentialNow(typedUsername: String, typedPassword: String) {
        // Run 14: this function is reached from a worker thread, and a worker thread does not know that the
        // window its tap came from has already gone. Android calls no listener when a click task is dropped,
        // when a prompt is closed without an answer, or when the activity finishes while a Send is in flight.
        // Without this guard the credential of a pairing the person already left gets sealed and dialled out
        // of a UI that is no longer there to say what happened — which is the same class of bug as the Back
        // press, one stage further along the same path.
        if (isFinishing || isDestroyed) {
            say(
                "pairing_send",
                "denied",
                "code=activity_not_live detail=activity_no_longer_live debug_build=${isDebugBuild()}",
            )
            return
        }
        val now = System.currentTimeMillis() / 1000L
        val decision = pairingSequence.sendDecision(typedUsername, typedPassword, now)
        val payload = pairingSequence.pending
        val info = pendingInfo
        val secondsRemaining = pairingSequence.secondsRemaining(now)
        if (!decision.allowed || payload == null || info == null) {
            val code = decision.code
            say(
                "pairing_send",
                "denied",
                "code=$code seconds_remaining=$secondsRemaining debug_build=${isDebugBuild()}",
            )
            statusText?.post { statusText?.text = "pockpass A-1: ${decision.userMessage}\n" }
            if (code == PairingSequence.CODE_EXPIRED || code == PairingSequence.CODE_NO_PENDING) {
                // The pairing is over either way; say so once and let the camera take the next QR.
                stopPairingCountdown("send_refused_$code")
                pairingSequence.clear()
                pendingInfo = null
            }
            return
        }
        pairingSequence.markSent() // one credential per pairing: a second tap finds nothing to send
        stopPairingCountdown("pairing_sent")
        pendingInfo = null
        // M2b-7 / run 16: the credential is what the person typed, in every build. A debug build used to
        // fabricate one when the fields were empty, because the emulator harnesses that drive it have no
        // fingers; the owner asked for that fabrication to go. `sendDecision` refused both-empty above and
        // allows only SOURCE_TYPED from here on, so there is no generated branch left to take: what goes
        // into the §7.1 plaintext is exactly what came out of the two fields, trimmed.
        val source = decision.source
        val (username, password) = Pair(typedUsername.trim(), typedPassword.trim())
        say(
            "pairing_send",
            "ok",
            "code=${decision.code} source=$source origin=${payload.origin} " +
                "session_id_prefix=${payload.sessionIdHex.take(12)} seconds_remaining=$secondsRemaining",
        )
        // M2b-7: the §7.1 plaintext is owned by a SecretBytes from the moment it exists. It can be read
        // only through `use`, and `use` zeroes it afterwards, including when the block throws.
        val secret = SecretBytes.adopt(CredentialLayout.encode(username, password))
        liveUsername = username
        livePassword = password
        say(
            "credential_generate",
            "ok",
            "code=credential_${source} layout=protocol_7_1 plaintext_bytes=${secret.originalSize} " +
                "username_chars=${username.length} password_chars=${password.length}",
        )
        setCredentialWindowSecure(true, "credential_generated")
        val sender = try {
            Hpke.senderContext(payload.publicKeyHex, hexOf(randomBytes(32)), info)
        } catch (e: Exception) {
            say("hpke_setup", "fail", "code=${rejectionCode(e)}")
            // Run 15: nothing has reached the relay, so the pairing goes back and the screen says so.
            refuseAfterNoSend(info, "hpke_setup_failed", "the encrypted pairing could not be prepared; nothing was sent.")
            return
        }
        // The suite and mode the sender was built with, stated before it is used. No key material:
        // the ephemeral private key is never logged, and the enc it produces appears in the seal row.
        say(
            "hpke_setup",
            "ok",
            "kem=DHKEM_X25519_HKDF_SHA256 kdf=HKDF_SHA256 aead=AES_256_GCM mode=single_shot",
        )
        // M2b-4: nothing leaves the phone until a person has answered *this* prompt, for *this* origin,
        // inside the window. The credential is already generated, so the prompt can say what is at stake.
        val approval = awaitApproval(payload.origin, payload.sessionIdHex.take(12), !secret.isZeroed, relay)
        if (!approval.approved) {
            // Run 15: a declined or expired approval transferred nothing, so the pairing is put back and
            // the stale "Approval: ..." line is taken down with it.
            refuseAfterNoSend(info, "approval_" + approval.code, approval.userMessage)
            return
        }
        // M2b-5: the second gate, decided separately from the first. A yes on screen is not a biometric,
        // and a phone with no enrolled biometric is not a person who said no.
        //
        // Run 19: the gate can be turned off in the app's settings. When it is off no prompt is shown
        // at all, and the row below records that the decision was the person's, made in settings, not
        // this shell's. The approval above stands either way.
        val biometricRequired = BiometricSetting.required(this)
        val biometricCode = if (biometricRequired) {
            BiometricGate.evaluate(this, isDebugBuild(), this::say)
        } else {
            say(
                "biometric_gate",
                "skipped",
                "reason=setting_off setting=biometric_required=false approval_still_required=true",
            )
            FillGate.CODE_SETTING_OFF
        }
        val fill = ApprovalGate.fillAllowed(approval, biometricCode, isDebugBuild(), biometricRequired)
        say(
            "fill_gate",
            if (fill.allowed) "ok" else "denied",
            "code=${fill.code} approval=${approval.code} biometric=$biometricCode " +
                "debug_build=${isDebugBuild()}",
        )
        if (!fill.allowed) {
            // Run 15: the gate said no - a biometric denial, a prompt walked away from (the owner's Back
            // press), a release build without proof - and nothing was sent, so the pairing is put back.
            // This is the path the "pairing approved, app stuck" report ended on: the approval row used
            // to keep its answer while this refusal was the real outcome.
            refuseAfterNoSend(info, "fill_gate_" + fill.code, fill.userMessage)
            return
        }
        // The plaintext is read exactly once, inside the block that zeroes it. Everything the seal row
        // reports afterwards is a size or a hash prefix recorded while the buffer was still live.
        var credentialShaPrefixHex = ""
        var decoded: Credential? = null
        val sealed = try {
            secret.use { plaintext ->
                credentialShaPrefixHex = hexOf(Bytes.sha256(plaintext)).take(12)
                decoded = CredentialLayout.parse(plaintext)
                Hpke.seal(sender, plaintext)
            }
        } catch (e: Exception) {
            say("hpke_seal", "fail", "code=${rejectionCode(e)}")
            // Run 15: sealing is local - the frame never left the phone - so the pairing goes back.
            refuseAfterNoSend(info, "hpke_seal_failed", "the credential could not be sealed; nothing was sent.")
            return
        }
        say(
            "hpke_seal",
            "ok",
            "suite=DHKEM_X25519_HKDF_SHA256/HKDF_SHA256/AES_256_GCM info_bytes=${info.size} " +
                "info_sha256_prefix=${hexOf(Bytes.sha256(info)).take(12)} " +
                "credential_bytes=${secret.originalSize} " +
                "credential_sha256_prefix=$credentialShaPrefixHex " +
                "enc_bytes=${sealed.encHex.length / 2} frame_bytes=${sealed.frameLengthBytes}",
        )
        say(
            "credential_zeroize",
            "ok",
            "code=credential_zeroed bytes=${secret.originalSize} zeroed=${secret.isZeroed} " +
                "reason=after_hpke_seal",
        )
        // Debug builds only (D-STORE-1): the probe exists to prove the keystore is reachable on a
        // test device; a release build has no user-facing reason to enumerate keystore entries.
        if (isDebugBuild()) {
            KeystoreProbe.run(this::say)
        }
        val ackFrame = try {
            exchange(sealed.frameHex, payload.sessionIdHex, sender)
        } catch (e: Exception) {
            say("pairing", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
            statusText?.post { statusText?.text = "pockpass A-1: pairing failed, see logcat\n" }
            // Run 15: the frame may have reached the relay, so the pairing is not put back - but the
            // approval surface is history now either way.
            resetApprovalSurface()
            clearCredential("exchange_failed")
            return
        }
        if (ackFrame == null) {
            // Two different failures share a null return: the relay refused the exchange, and the
            // relay accepted it but no ack came back. §9 wants the first one named on screen, so the
            // sentence the relay itself caused is not overwritten by the generic "no ack" line.
            val refusal = relayRefusal
            if (refusal != null) {
                say("pairing", "fail", "result=relay_refused message=${safe(refusal)}")
                resetApprovalSurface() // Run 15: the frame reached the relay; the pairing is spent.
                clearCredential("relay_refused")
                return
            }
            say("pairing", "fail", "result=no_ack")
            statusText?.post { statusText?.text = "pockpass A-1: no ack arrived, see logcat\n" }
            resetApprovalSurface() // Run 15: as above - the exchange was attempted, so no restore.
            clearCredential("no_ack")
            return
        }
        val ack = try {
            AckFormat.verify(
                ackFrame,
                Hpke.export(
                    sender,
                    Bytes.encodeUtf8(Hpke.EXPORTER_CONTEXT),
                    Hpke.EXPORTER_LENGTH,
                ),
                ackFrame.copyOfRange(0, AckFormat.NONCE_BYTES),
                payload.sessionIdHex,
            )
        } catch (e: Exception) {
            say("ack_verify", "fail", "code=${rejectionCode(e)} frame_bytes=${ackFrame.size}")
            statusText?.post { statusText?.text = "pockpass A-1: ack did not verify, see logcat\n" }
            resetApprovalSurface() // Run 15: the exchange happened; the approval rows are history.
            clearCredential("ack_verify_failed")
            return
        }
        say(
            "ack_verify",
            "ok",
            "frame_bytes=${ackFrame.size} status=${ack.status} error_code=${ack.errorCode} " +
                "session_prefix=${ack.sessionIdPrefixHex}",
        )
        // §7.2: the ack's status byte is the answer, not the frame. 0x00 says the browser filled the form;
        // 0x01 says it refused. The credential was delivered and the ack verified either way, so treating a
        // verified ack as success is what let the phone read "pairing succeeded" while the extension popup
        // read fill_failed on the same session. The reason itself is not in the ack — §7.2 carries one byte
        // of status and one byte of error code — so the sentence points at the popup, which is where the
        // page-level reason lives.
        if (!AckOutcome.filled(ack.status)) {
            say(
                "pairing",
                "fail",
                "result=${AckOutcome.code(ack.status)} ack_status=${ack.status} error_code=${ack.errorCode} " +
                    "credential_sha256_prefix=$credentialShaPrefixHex",
            )
            val refusal = AckOutcome.userMessage(ack.status)
            statusText?.post { statusText?.text = "pockpass A-1: $refusal\n" }
            // Run 1.13: the pairing is over, so the autofill context goes first and the fields go empty
            // with it. The credential is then shown again for a human — a refused fill usually means the
            // page had no field to fill, and typing it in by hand is what the manual-entry panel exists
            // for — but in READ_ONLY mode, so the fallback cannot become a save offer.
            // Run 15: the approval rows come down with it; the manual-entry panel is what the screen is
            // for now, and "Approval: pairing approved" next to it is the stale surface this run removes.
            resetApprovalSurface()
            clearCredential(CredentialScreen.EVENT_FILL_REFUSED)
            showManualEntry(decoded, CredentialScreen.Mode.READ_ONLY)
            return
        }
        say("pairing", "ok", "result=${AckOutcome.CODE_FILLED} credential_sha256_prefix=$credentialShaPrefixHex")
        // Run 1.13: a confirmed fill is the end of the credential. The browser has the value now, so the
        // shell stops holding it, cancels the autofill context the typing created, and empties the two
        // fields — instead of leaving a live password on screen for a provider to offer to save.
        statusText?.post {
            statusText?.text = "pockpass A-1: ${AckOutcome.userMessage(ack.status)}\n"
        }
        resetApprovalSurface() // Run 15: success is terminal too; the status line carries the outcome.
        clearCredential(CredentialScreen.EVENT_FILL_CONFIRMED)
    }

    /** wss to the relay, send the §5.4.3 frame, wait for the ack frame the relay forwards back.
     *
     * The session was created by the extension (not this app). This app only joins as the
     * phone role per PROTOCOL.md §5.2. The app does NOT create sessions, hold extension tokens,
     * or know the extension origin. */
    private fun exchange(frameHex: String, sessionIdHex: String, sender: org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation): ByteArray? {
        val endpoint = relay
        relayRefusal = null
        if (endpoint == null) {
            relayRefusal = relayUserMessage
            say("relay_join", "fail", "code=$relayCode message=${safe(relayUserMessage)}")
            statusText?.post { statusText?.text = "pockpass A-1: ${safe(relayUserMessage)}\n" }
            return null
        }
        say(
            "exchange",
            "start",
            "host=${endpoint.host} port=${endpoint.port} tls=${endpoint.secure} frame_bytes=${frameHex.length / 2}",
        )
        // §5.2: connect directly to the WebSocket (phone role).
        // Session already exists — created by the extension, not this app.
        val client = WsClient(
            endpoint.host,
            endpoint.port,
            endpoint.secure,
            isDebugBuild(),
            assets,
            5000,
            { line -> say("wss", "info", line) },
        )
        try {
            if (!client.connect("/connect?session_id=$sessionIdHex&role=phone")) {
                val code = client.lastRelayCode
                val why = if (code == null) {
                    "relay_code=none status=${client.lastUpgradeStatus}"
                } else {
                    "relay_code=$code message=${safe(RelaySettings.relayMessage(code))}"
                }
                say("ws_upgrade", "fail", "host=${endpoint.host} port=${endpoint.port} $why")
                if (code != null) {
                    relayRefusal = RelaySettings.relayMessage(code)
                    statusText?.post {
                        statusText?.text = "pockpass A-1: ${relayRefusal}\n"
                    }
                }
                return null
            }
            say("ws_upgrade", "ok", "host=${endpoint.host} port=${endpoint.port} tls=${endpoint.secure} role=phone")
            client.sendBinary(Bytes.fromHex(frameHex))
            say("credential_send", "ok", "frame_bytes=${frameHex.length / 2}")
            val frame = client.readBinary(ACK_WAIT_MS.toLong())
            if (frame == null) {
                say("ack_receive", "fail", "error=no_frame within_ms=$ACK_WAIT_MS")
                return null
            }
            say("ack_receive", "ok", "frame_bytes=${frame.size}")
            return frame
        } finally {
            client.close()
        }
    }

    // --- approval, fill, and clearing (M2b-4 / M2b-6 / M2b-7) ------------------

    /**
     * Show the approval prompt and wait for an answer.
     *
     * The rule lives in `ApprovalGate.decide`, not here: this function supplies the four facts the rule
     * reads (what was asked, which button was pressed, when, and whether there is anything to send) and
     * waits one second past the window when nobody answers, so a timeout is *measured* as an expiry by
     * the same rule that measures a late click rather than being declared by an `if` in the UI.
     */
    private fun awaitApproval(
        origin: String,
        sessionPrefixHex: String,
        credentialPresent: Boolean,
        dialEndpoint: RelayEndpoint?,
    ): ApprovalGate.Decision {
        val request = ApprovalRequest(
            origin = origin,
            sessionPrefixHex = sessionPrefixHex,
            requestedAtEpochSec = System.currentTimeMillis() / 1000L,
        )
        val latch = CountDownLatch(1)
        approvalAction = ""
        approvalLatch = latch
        approvalText?.post {
            approvalText?.text = ApprovalGate.promptText(
                origin = request.origin,
                sessionPrefixHex = request.sessionPrefixHex,
                windowSeconds = request.windowSeconds,
                relay = dialEndpoint,
            )
            approvalText?.visibility = View.VISIBLE
            approvalHeading?.visibility = View.VISIBLE
            approveButton?.visibility = View.VISIBLE
            denyButton?.visibility = View.VISIBLE
            // Stage 3: a question the person has to answer is worth scrolling to. The prompt sits below the
            // relay rows, so on a short window it can arrive already scrolled past — and an unanswered
            // prompt that is off screen reads, to the person, exactly like one that never appeared.
            revealControlsRow(approvalHeading)
        }
        val answered = latch.await(request.windowSeconds + 1, TimeUnit.SECONDS)
        approvalLatch = null
        val action = approvalAction
        val actionEpochSec = if (answered && action.isNotEmpty()) {
            System.currentTimeMillis() / 1000L
        } else {
            // Nobody answered. State that as a decision taken one second past the window: the same rule
            // then reports `approval_expired`, and an unanswered prompt is never read as a yes.
            request.requestedAtEpochSec + request.windowSeconds + 1
        }
        val decision = ApprovalGate.decide(
            request = request,
            action = if (answered && action.isNotEmpty()) action else ApprovalGate.ACTION_APPROVE,
            actionEpochSec = actionEpochSec,
            credentialPresent = credentialPresent,
        )
        val openSeconds = actionEpochSec - request.requestedAtEpochSec
        say("approval", if (decision.approved) "ok" else "denied", ApprovalGate.row(request, decision, openSeconds))
        approvalText?.post {
            approvalText?.text = "Approval: ${decision.userMessage}\n"
            approveButton?.visibility = View.GONE
            denyButton?.visibility = View.GONE
        }
        return decision
    }

    /** A button press records the action and releases the wait. Nothing else can answer the prompt. */
    private fun answerApproval(action: String) {
        val latch = approvalLatch ?: return
        approvalAction = action
        say("approval_click", "ok", "action=$action")
        latch.countDown()
    }

    /**
     * Run 15: hide the approval surface completely - heading, decision line, and both answer buttons.
     *
     * The approval rows exist for one question and one answer, and once the flow has reached a terminal
     * outcome the rows are history. Leaving them up was the defect: `awaitApproval` writes the decision
     * into `approval_text` and nothing ever removed it, so a fill refusal downstream of an approval left
     * the screen reading "Approval: pairing approved" while the status line correctly said nothing had
     * been sent. Two sentences contradicting each other on one screen is what "the app is stuck showing
     * approved" looked like from the phone. Every terminal path of the send flow calls this, so the
     * approval surface is either a live question or gone - never a stale answer.
     */
    private fun resetApprovalSurface() {
        approvalHeading?.post {
            approvalHeading?.visibility = View.GONE
            approvalText?.text = ""
            approvalText?.visibility = View.GONE
            approveButton?.visibility = View.GONE
            denyButton?.visibility = View.GONE
        }
    }

    /**
     * Run 15: the one way a refusal after [PairingSequence.markSent] ends, for every refusal that
     * transferred nothing. Three acts in the order the screen needs them: the pairing goes back to where
     * it was (`restoreUnsent` - same payload, same QR text, same expiry), the credential the flow was
     * holding is cleared exactly as before (autofill context cancelled, fields emptied), and the screen
     * is left saying the pairing is open again with the refusal itself, so a retry is a retype and a
     * tap, not an app restart. The status line names the refusal and then, when the pairing was really
     * restored, what to do next; a refusal after the relay does not come through here at all.
     *
     * @return true when the pairing was restored.
     */
    private fun refuseAfterNoSend(info: ByteArray?, reason: String, refusalMessage: String): Boolean {
        val restored = pairingSequence.restoreUnsent()
        // Run 15: the undo is an act, and an act that leaves no row is an act nobody can check - the
        // same rule the rest of this shell follows. `restored=false` means the refusal came when there
        // was nothing to put back (already sent, already cleared), which is a different fact.
        say("pairing_restore", if (restored) "ok" else "noop", "reason=$reason restored=$restored")
        resetApprovalSurface()
        clearCredential(reason)
        if (restored) {
            // The pairing is open again: the HPKE info binding and the origin the countdown names go back
            // with it, and the TTL bar starts again, because the window the QR carries is still the window
            // the person has to act in. `clearCredential` above has already stopped any running countdown,
            // so starting it here is the only writer. The status hold keeps the refusal message on screen
            // for its read instead of letting the first tick replace it mid-sentence.
            countdownStatusHoldUntilMs = System.currentTimeMillis() + COUNTDOWN_STATUS_HOLD_MS
            pendingInfo = info
            pendingOrigin = pairingSequence.pending?.origin
            startPairingCountdown()
            // Run 17: the pairing is open again and the fields are live for a retype - the hold records
            // it, so a pause inside the grace does not end the state the refusal just restored.
            credentialHold.credentialBecameLive()
        }
        statusText?.post {
            // Run 15: the refusal messages do not all end the same way - some carry a full stop, some do
            // not - and the sentence appended after them must not run into the last one. Normalise here,
            // once, instead of teaching every message to end with punctuation.
            val base = refusalMessage.trimEnd('.', '!', ' ', '\n')
            statusText?.text = "pockpass A-1: $base." +
                if (restored) " The pairing is still open: retype the credential and tap Send.\n" else "\n"
        }
        return restored
    }

    /** One credential field, exactly as [CredentialScreen] describes it. */
    private fun newCredentialField(spec: CredentialScreen.FieldSpec): EditText = EditText(this).apply {
        setSingleLine(true)
        hint = "${spec.autofillHint} to send"
        setInputType(
            when (spec.inputType) {
                // Not TYPE_TEXT_VARIATION_VISIBLE_PASSWORD: that variation is the one the platform
                // documents as answering with a saved-credential offer. Run 16: the field keeps the
                // platform's own obscuring transformation for that reason - the password is masked
                // unless the person reveals it with the eye beside the field ([togglePasswordReveal]),
                // and the reveal is an act with a deadline and a log row, not a default.
                CredentialScreen.INPUT_TYPE_TEXT_PASSWORD ->
                    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
                        InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                else -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            },
        )
        setAutofillHints(spec.autofillHint)
        importantForAutofill = autofillFlag(spec.autofill)
        // Stage 2: no `setPadding` here any more. Spacing on this screen is the layout's business, and the
        // field's own default padding is what a Material text field expects to have.
    }

    private fun autofillFlag(autofill: String): Int =
        if (autofill == CredentialScreen.AUTOFILL_YES) View.IMPORTANT_FOR_AUTOFILL_YES else View.IMPORTANT_FOR_AUTOFILL_NO

    /**
     * Move the two credential fields in or out of the autofill structure, and answer how many views it
     * touched. Out of the structure is what a provider has nothing to save from; the hints go with it,
     * because a field that is not autofillable has no business advertising what it wants filled.
     */
    private fun applyCredentialFieldMode(mode: CredentialScreen.Mode): Int {
        var touched = 0
        val specs = CredentialScreen.fields(mode)
        for ((index, field) in listOf(usernameField, passwordField).withIndex()) {
            val spec = specs[index]
            field?.let {
                it.importantForAutofill = autofillFlag(spec.autofill)
                if (spec.autofill == CredentialScreen.AUTOFILL_YES) {
                    it.setAutofillHints(spec.autofillHint)
                } else {
                    it.setAutofillHints() // View: an empty hint array sets null
                }
                it.requestLayout()
                touched += 1
            }
        }
        return touched
    }

    /**
     * The autofill manager this activity's context has, or null when the device has no enabled service.
     * Not caught here: the two callers below each report a throw differently.
     *
     * Measured against the SDK stubs this module compiles against (javap on `android-34`, `android-35`
     * and `android-37.0`'s `android.jar`): neither `View` nor `Activity` nor `Context` publishes a
     * `getAutofillManager()` method, and `Context.AUTOFILL_SERVICE` only appears in the API 37 stubs. So
     * the typed `Context.getSystemService(Class)` call is the form that names the manager on every SDK
     * this shell has been built against, and `compileSdk 35` compiles it.
     */
    private fun autofillManager(): AutofillManager? = getSystemService(AutofillManager::class.java)

    /** The autofill service this user has, named the way a log row may name it. */
    private fun autofillServiceName(): String = try {
        autofillManager()?.getAutofillServiceComponentName()?.flattenToShortString() ?: "none"
    } catch (e: Exception) {
        "unavailable"
    }

    /**
     * Run 1.13: "do not commit this autofill context". The password manager's save offer comes from a
     * committed context whose savable views changed, so the only moment this helps is while the activity
     * is resumed and the fields still hold the values — which is why [clearCredential] calls it before
     * it empties them. It reports whether the device had a manager at all (`manager=present` /
     * `manager=absent`); a shell on a device with no provider says `absent` rather than pretending to have
     * cancelled something.
     */
    private fun cancelAutofillSession(mode: CredentialScreen.Mode, reason: String): Boolean {
        val manager = try {
            autofillManager()
        } catch (e: Exception) {
            say("autofill_cancel", "fail", "code=autofill_manager_unavailable reason=$reason")
            null
        }
        val present = manager != null
        if (manager != null) {
            try {
                manager.cancel()
            } catch (e: Exception) {
                say(
                    "autofill_cancel",
                    "fail",
                    "code=${CredentialScreen.CODE_CANCEL_THREW} reason=$reason exception=${e.javaClass.simpleName}",
                )
                return false
            }
        }
        // Only after the cancel: the platform ends a context when commit() is called *or all savable
        // views are gone*, so taking the fields out of the structure first would let the framework
        // finish the context on its own terms before the app said no.
        val cleared = applyCredentialFieldMode(mode)
        say(
            "autofill_cancel",
            if (present) "ok" else "warn",
            CredentialScreen.row(mode, reason, present, cleared, autofillServiceName()),
        )
        return present
    }

    /**
     * M2b-6: decode what was sealed and put it into the two fields, without printing either half.
     *
     * Run 1.13: this panel exists for the case where the fill was refused — the credential is worth
     * showing because typing it in by hand is the fallback. It is shown in
     * [CredentialScreen.Mode.READ_ONLY]: the two fields leave the autofill structure before the values
     * land in them, so the fallback a person needs is never a save offer a provider gets to make. The
     * credential is live again while it is on screen, so the secure-window flag goes back on with it.
     */
    private fun showManualEntry(credential: Credential?, mode: CredentialScreen.Mode) {
        if (credential == null) {
            say("manual_fill", "fail", "code=fill_fields_empty reason=no_decoded_credential")
            return
        }
        val fields = try {
            ManualEntry.plan(credential)
        } catch (e: ManualEntryException) {
            say("manual_fill", "fail", "code=${e.code} message=${safe(e.userMessage)}")
            statusText?.post { statusText?.text = "pockpass A-1: ${safe(e.userMessage)}\n" }
            return
        }
        say("manual_fill", "ok", ManualEntry.row(fields))
        usernameField?.post {
            val touched = applyCredentialFieldMode(mode)
            usernameField?.setText(fields[0].value)
            usernameField?.visibility = View.VISIBLE
            passwordField?.setText(fields[1].value)
            passwordField?.visibility = View.VISIBLE
            clearCredentialButton?.visibility = View.VISIBLE
            // Stage 3: the credential has been read out into rows that may be scrolled past; show the row
            // the person reads.
            revealControlsRow(usernameField)
            say(
                "autofill_hints",
                "ok",
                "hints=${fields.joinToString(separator = ",") { it.autofillHint }} " +
                    "service=${autofillServiceName()} fields=$touched mode=manual_entry " +
                    "autofill=${CredentialScreen.fields(mode).first().autofill}",
            )
        }
        liveUsername = fields[0].value
        livePassword = fields[1].value
        // Run 17: a credential is on screen, by hand or by fill - the same hold rule applies: a pause
        // must not end this state inside the grace.
        credentialHold.credentialBecameLive()
        setCredentialWindowSecure(true, "manual_entry_" + CredentialScreen.modeName(mode))
    }

    /**
     * Run 16 (owner field feedback): the eye beside the password field. The field starts masked; this
     * is the only reveal, and it is bounded - ten seconds ([PasswordReveal.WINDOW_MS]), then hidden
     * again on its own. A tap while the password is showing hides it at once rather than extending the
     * window: the icon means "the state flips", and the flip is what the person pressed.
     */
    private fun togglePasswordReveal() {
        val now = System.currentTimeMillis()
        if (PasswordReveal.isRevealed(now, passwordRevealUntilMs)) {
            hidePasswordReveal("user_toggle")
            return
        }
        passwordRevealUntilMs = PasswordReveal.revealUntil(now)
        passwordField?.transformationMethod = null
        passwordRevealButton?.setImageResource(R.drawable.ic_eye_off)
        passwordRevealButton?.contentDescription = "Hide password"
        schedulePasswordRevealAutoHide()
        say("password_reveal", "ok", PasswordReveal.row(PasswordReveal.STATE_REVEALED, "user_toggle"))
    }

    /**
     * The one writer of the hidden state: the mask back on, the icon and its description back to
     * "Show password", the pending auto-hide removed. Called by the toggle, by the auto-hide runnable
     * and by [clearCredential] - a credential that is gone has no value on screen to be revealed.
     */
    private fun hidePasswordReveal(reason: String) {
        passwordRevealUntilMs = 0L
        passwordRevealAutoHide?.let { passwordRevealHandler.removeCallbacks(it) }
        passwordRevealAutoHide = null
        passwordField?.transformationMethod = PasswordTransformationMethod.getInstance()
        passwordRevealButton?.setImageResource(R.drawable.ic_eye)
        passwordRevealButton?.contentDescription = "Show password"
        say("password_reveal", "ok", PasswordReveal.row(PasswordReveal.STATE_HIDDEN, reason))
    }

    /**
     * The auto-hide, scheduled from the window itself so there is no second copy of the ten seconds.
     * The runnable asks the window at fire time rather than masking unconditionally: a reveal that was
     * re-armed inside the window moved its deadline, and a runnable scheduled before that re-arm must
     * not mask the fresh reveal on the old schedule.
     */
    private fun schedulePasswordRevealAutoHide() {
        passwordRevealAutoHide?.let { passwordRevealHandler.removeCallbacks(it) }
        val runnable = Runnable {
            if (PasswordReveal.isRevealed(System.currentTimeMillis(), passwordRevealUntilMs)) {
                hidePasswordReveal("window_expired")
            }
        }
        passwordRevealAutoHide = runnable
        passwordRevealHandler.postDelayed(runnable, PasswordReveal.WINDOW_MS)
    }

    /**
     * Stop holding the credential: drop the two strings, empty the fields, and turn the secure-window
     * flag off. The byte counts are what a log row can assert on; the values are not in it.
     */
    private fun clearCredential(reason: String) {
        val usernameChars = liveUsername?.length ?: 0
        val passwordChars = livePassword?.length ?: 0
        liveUsername = null
        livePassword = null
        // Run 17: every end of a credential ends the hold's record too - send, failure, expiry, the
        // deferred pause clear, the activity going away. One path ends credentials, so one place ends
        // the record.
        credentialHold.credentialEnded()
        stopPairingCountdown("credential_cleared_$reason")
        val pairingStillOpen = pairingSequence.isPending
        usernameField?.post {
            // Run 1.13 order, because the order is the point: cancel the autofill context, take the two
            // fields out of the autofill structure, and only then empty them. A credential this shell is
            // done with must not stay a thing a password manager can be offered.
            cancelAutofillSession(CredentialScreen.Mode.READ_ONLY, reason)
            usernameField?.setText("")
            passwordField?.setText("")
            // Run 16: a credential that is gone has no value on screen to be revealed, so the reveal
            // ends with it - mask back on, icon back to "Show password", auto-hide removed.
            hidePasswordReveal("credential_cleared_$reason")
            // Run 1.13: what stays on screen depends on whether anything is still open. A pairing that is
            // open is a pairing the person can still send, so its two fields stay there - emptied, and back
            // in ENTRY because typing into a live pairing is what ENTRY is for - and so does the Clear
            // credential button, which is the only way to end a pairing the person no longer wants. Hiding
            // the Clear button while a pairing is open would leave a pairing with no exit.
            val visibility = if (pairingStillOpen) View.VISIBLE else View.GONE
            if (pairingStillOpen) applyCredentialFieldMode(CredentialScreen.Mode.ENTRY)
            usernameField?.visibility = visibility
            passwordField?.visibility = visibility
            clearCredentialButton?.visibility = visibility
            sendCredentialButton?.visibility = visibility
        }
        setCredentialWindowSecure(false, reason)
        say(
            "credential_clear",
            "ok",
            "code=credential_cleared username_chars=$usernameChars password_chars=$passwordChars " +
                "reason=$reason",
        )
    }

    /**
     * FLAG_SECURE while a credential is live: the platform's own way of saying "this window may not be
     * screenshotted, recorded, or mirrored". It is on for exactly the span in which the shell holds a
     * credential, and the row states which span that was.
     */
    private fun setCredentialWindowSecure(on: Boolean, reason: String) {
        // The flag belongs to the window, and a window belongs to the UI thread: pairing() runs on its
        // own thread, so the change is made where it is allowed and the wait makes the log row that
        // reports it ordered with the rows around it rather than racing them.
        val applied = CountDownLatch(1)
        var secure = false
        runOnUiThread {
            if (on) {
                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            secure = (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
            applied.countDown()
        }
        // `await` reports whether the UI thread got to the flag in time. That boolean, not a latch count,
        // is what the row says: a flag nobody applied must not be logged as a flag that was.
        val done = applied.await(5, TimeUnit.SECONDS)
        say(
            "window_secure",
            if (done) "ok" else "fail",
            "flag=secure state=${if (secure) "on" else "off"} reason=$reason " +
                "applied=${if (done) "yes" else "no"} debug_build=${isDebugBuild()}",
        )
    }

    /** The values `say()` must never let through, for as long as the shell is holding them. */
    private fun liveSecretBytes(): List<ByteArray> {
        val out = ArrayList<ByteArray>(2)
        liveUsername?.let { out.add(it.toByteArray(Charsets.UTF_8)) }
        livePassword?.let { out.add(it.toByteArray(Charsets.UTF_8)) }
        return out
    }

    // --- diagnostics ----------------------------------------------------------

    /**
     * Show a compact diagnostics block on screen: Android version, device model, camera IDs, relay
     * status. No secrets — no tokens, no credentials, no session id. The relay line is
     * `scheme://host:port` and nothing more: no query, no session id. (2026-12-24 review: this
     * comment used to promise "no relay URL" while the block printed exactly the host:port it
     * builds below - the address is not secret (the owner typed it into settings), but the
     * contract should say what is logged, so: the relay address without its query.)
     *
     * Run 15: this used to be written into the status line at every launch, which made a developer
     * surface the first thing a person read. It is behind a long press on the status line now -
     * undiscoverable by accident, still one gesture away - and the setup instructions that used to ride
     * along when no relay was saved belong to the setup panel now, not to a diagnostics block.
     */
    private fun showDiagnostics() {
        val relayHost = relay?.host ?: "none"
        val relayPort = relay?.port ?: -1
        val relaySecure = relay?.secure ?: false
        val relayScheme = if (relaySecure) "wss" else "ws"
        val relayUrl = if (relay != null) "$relayScheme://$relayHost:$relayPort" else "not configured"

        val manager = getSystemService(Context.CAMERA_SERVICE) as? CameraManager
        val cameraIds = manager?.cameraIdList?.joinToString(",") ?: "error"

        val sb = StringBuilder()
        sb.append("=== Diagnostics ===\n")
        sb.append("Android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})\n")
        sb.append("Device: ${Build.MANUFACTURER} ${Build.MODEL}\n")
        sb.append("Cameras: $cameraIds\n")
        sb.append("Relay: $relayUrl\n")
        sb.append("Debug build: ${isDebugBuild()}\n")
        sb.append("===================\n")

        statusText?.post { statusText?.text = sb.toString() }
        say("diagnostics", "ok", "android=${Build.VERSION.RELEASE} model=${Build.MANUFACTURER} ${Build.MODEL} cameras=$cameraIds relay=$relayUrl debug=${isDebugBuild()}")
    }

    // --- logging --------------------------------------------------------------

    /**
     * The only way this shell writes to logcat, and it asks [LogSafe] first (M2b-7). While a credential
     * is live the check is against that credential, so a row that repeated it would be replaced by a
     * row that says the attempt happened and what was found is not repeated.
     */
    private fun say(step: String, outcome: String, detail: String) {
        val live = liveSecretBytes()
        val verdict = LogSafe.verdict(detail, live)
        if (verdict.code != LogSafe.CODE_SAFE) {
            Log.i(TAG, "A1_STEP name=log_safe status=denied code=${verdict.code} step=$step checked=${live.size}")
        }
        val line = "A1_STEP name=$step status=$outcome ${verdict.detail}".trim()
        Log.i(TAG, line)
        if (outcome == "fail" || outcome == "denied") {
            Log.e(TAG, line)
        }
    }

    /**
     * Which relay this launch dials, and it is the only place that answers that question.
     *
     * The values handed to `RelaySettings.resolve` are the four the phone can know: the address saved in
     * this app's settings, the `--es relay_url` a developer typed, the `--es relay_host`/`--es relay_port`
     * pair the emulator harnesses have passed since run 6, and whether this APK is debuggable. The QR is
     * not one of them: §6.2(d) says the phone ignores any relay address in a QR, and `Qr.parse` has no
     * relay field to put one in.
     */
    private fun resolveRelay(): RelayResolution = RelaySettings.resolve(
        typedUrl = intent.getStringExtra(EXTRA_RELAY_URL),
        hostExtra = intent.getStringExtra(EXTRA_HOST),
        portExtra = if (intent.hasExtra(EXTRA_PORT)) intent.getIntExtra(EXTRA_PORT, -1) else null,
        storedUrl = RelaySettings.rawStored(this),
        debugBuild = isDebugBuild(),
    )

    /**
     * Save (or clear) the relay address from the settings field. This is the §6.2(d) path: the address a
     * launch dials is the one saved here, and an address the dial path would refuse is never saved.
     */
    private fun saveRelaySetting() {
        val typed = relayInput?.text?.toString()?.trim() ?: ""
        if (typed.isEmpty()) {
            RelaySettings.clear(this)
            relay = null
            relayCode = "relay_not_configured"
            relayUserMessage = RelaySettings.MSG_NOT_CONFIGURED
            relayConfigured = false
            // Close camera if open — user wants to reconfigure relay first.
            closeCameraForReconfigure()
            say("relay_save", "ok", "code=relay_setting_cleared url=none")
            statusText?.post { statusText?.text = "pockpass A-1: ${RelaySettings.MSG_NOT_CONFIGURED}\n" }
            return
        }
        try {
            val endpoint = RelaySettings.store(this, typed, isDebugBuild())
            relay = endpoint
            relayCode = ""
            relayUserMessage = ""
            relayConfigured = true
            say(
                "relay_save",
                "ok",
                "source=${RelaySettings.SOURCE_STORED} url=${endpoint.url} tls=${endpoint.secure}",
            )
            statusText?.post {
                val sb = StringBuilder()
                sb.append("pockpass A-1: relay set to ${endpoint.url}\n")
                sb.append("Camera off — tap Scan to read a Pockpass QR\n")
                statusText?.text = sb.toString()
            }
            // Run 14: relay being saved is not the camera being on. This call exists to print the gate row
            // that says so (`missing=scan_toggle`); the camera opens on the tap, not on the save.
            maybeOpenCamera()
            // Run 15: the edit is done - fold the settings section back up. The clear path above stays
            // open on purpose: an emptied field means the person is about to type a new address.
            relaySection?.post { relaySection?.visibility = View.GONE }
            settingsButton?.post { settingsButton?.text = "Settings" }
        } catch (e: RelaySettingException) {
            say(
                "relay_save",
                "fail",
                "code=${e.code} message=${safe(e.userMessage)} debug_build=${isDebugBuild()}",
            )
            statusText?.post { statusText?.text = "pockpass A-1: ${safe(e.userMessage)}\n" }
        }
    }

    /**
     * Run 19: the moment the person flips the biometric gate. The choice is stored at once, not on
     * some other button's save: unlike the relay address there is no grammar to validate, and a
     * toggle that waits for a second save is a toggle that gets lost. The row records the direction;
     * the status line says what the off side gives up, because the person should read it at the
     * moment they choose it and not in a document.
     */
    private fun onBiometricSettingChanged(required: Boolean) {
        BiometricSetting.store(this, required)
        say(
            "biometric_setting",
            "ok",
            "code=setting_saved required=$required approval_still_required=true",
        )
        statusText?.post {
            statusText?.text = if (required) {
                "pockpass A-1: biometric approval on\n"
            } else {
                "pockpass A-1: biometric approval OFF - pairings send after the on-screen approval only\n"
            }
        }
    }

    // --- run 15: first-run setup and in-app settings ---------------------------------------

    /**
     * Run 15: the setup panel's one act. The typed address goes through the same store the Settings
     * section uses - same grammar, same refusals, same §6.2(d) key - and when it saves, the phone is
     * handed to the scanner. An empty field is a refusal here and only here: a first run has nothing
     * stored to clear, so "clear" would just be a second way of saying "not yet".
     */
    private fun finishFirstRunSetup() {
        val typed = setupRelayInput?.text?.toString()?.trim() ?: ""
        if (typed.isEmpty()) {
            setupError?.post {
                setupError?.text = "Enter your relay address to get started."
                setupError?.visibility = View.VISIBLE
            }
            say("setup", "fail", "code=relay_missing")
            return
        }
        try {
            val endpoint = RelaySettings.store(this, typed, isDebugBuild())
            relay = endpoint
            relayCode = ""
            relayUserMessage = ""
            relayConfigured = true
            say(
                "setup",
                "ok",
                "source=${RelaySettings.SOURCE_STORED} url=${endpoint.url} tls=${endpoint.secure} first_run=true",
            )
            setupError?.post { setupError?.visibility = View.GONE }
            showMainScreen()
            statusText?.post {
                val sb = StringBuilder()
                sb.append("pockpass A-1: relay set to ${endpoint.url}\n")
                sb.append("pockpass A-1: ${getString(R.string.status_initial)}\n")
                statusText?.text = sb.toString()
            }
            // Same as a save from Settings: the gate row that says the camera is still off until the tap.
            maybeOpenCamera()
        } catch (e: RelaySettingException) {
            say(
                "setup",
                "fail",
                "code=${e.code} message=${safe(e.userMessage)} debug_build=${isDebugBuild()}",
            )
            setupError?.post {
                setupError?.text = safe(e.userMessage)
                setupError?.visibility = View.VISIBLE
            }
        }
    }

    /**
     * Run 15 §4: the Test connection action, shared by the setup panel and the Settings section.
     *
     * The typed address goes through the same grammar as Save (RelaySettings.parse), so a test can
     * never dial an address the phone would refuse to save; then one live check follows: a GET to
     * the relay's /health (RelayHealth), the endpoint the relay's own container healthcheck polls.
     * The button stays disabled for the duration - a second tap would only queue a second socket -
     * and the verdict lands in the small line under the button, never in the main status line, so a
     * test cannot disturb the pairing state above it. Nothing is saved by testing: the address is
     * committed by Get started / Save relay address alone, and the test sends no token and no
     * credential - /health takes neither.
     */
    private fun runConnectionTest(fromSetupPanel: Boolean) {
        val input = if (fromSetupPanel) setupRelayInput else relayInput
        val errorView =
            if (fromSetupPanel) setupError else findViewById<TextView>(R.id.relay_error)
        val testButton =
            if (fromSetupPanel) findViewById<Button>(R.id.setup_test_button)
            else findViewById<Button>(R.id.relay_test_button)
        val testStatus =
            if (fromSetupPanel) findViewById<TextView>(R.id.setup_test_status)
            else findViewById<TextView>(R.id.relay_test_status)
        val typed = input?.text?.toString()?.trim() ?: ""
        if (typed.isEmpty()) {
            say("connection_test", "fail", "code=relay_missing stage=grammar")
            errorView?.post {
                errorView?.text =
                    if (fromSetupPanel) "Enter your relay address to get started."
                    else "Enter a relay address to test."
                errorView?.visibility = View.VISIBLE
            }
            return
        }
        val endpoint = try {
            RelaySettings.parse(typed, isDebugBuild())
        } catch (e: RelaySettingException) {
            say("connection_test", "fail", "code=${e.code} message=${safe(e.userMessage)} stage=grammar")
            errorView?.post {
                errorView?.text = safe(e.userMessage)
                errorView?.visibility = View.VISIBLE
            }
            return
        }
        testButton?.isEnabled = false
        testStatus?.post {
            testStatus?.text = "Testing ${endpoint.url} ..."
            testStatus?.visibility = View.VISIBLE
            testStatus?.setTextColor(resources.getColor(R.color.pockpass_text_secondary, theme))
        }
        // One short-lived worker, the same shape as the scan threads: a check that takes seconds
        // must not sit on the main thread, and a check must not become a background service - when
        // it answers, it is done.
        Thread {
            val result = RelayHealth.check(endpoint)
            say(
                "connection_test",
                if (result.ok) "ok" else "fail",
                "url=${endpoint.url} tls=${endpoint.secure} code=${result.code}",
            )
            val color = if (result.ok) R.color.pockpass_success else R.color.pockpass_error
            testStatus?.post {
                testStatus?.text = safe(result.message)
                testStatus?.visibility = View.VISIBLE
                testStatus?.setTextColor(resources.getColor(color, theme))
            }
            testButton?.post { testButton?.isEnabled = true }
        }.start()
    }

    /**
     * Run 15: the settings toggle. The relay address is this app's only setting, and it is behind one
     * tap now instead of being a permanent row. Opening pre-fills the field with what is stored, so the
     * section always shows the current address rather than whatever was last typed into it.
     */
    private fun toggleRelaySection() {
        val section = relaySection ?: return
        val opening = section.visibility != View.VISIBLE
        if (opening) {
            relayInput?.setText(RelaySettings.rawStored(this) ?: "")
        }
        section.post { section.visibility = if (opening) View.VISIBLE else View.GONE }
        settingsButton?.post { settingsButton?.text = if (opening) "Close" else "Settings" }
        say("settings", "ok", "action=${if (opening) "open" else "close"}")
    }

    /**
     * Run 15: the two screens are never up together. The setup panel owns the window while it is up,
     * because a first run's job is one field and one button - a scanner, a control panel and a status
     * line beside it are noise until the address exists. `pairing_progress` is the one view this does
     * not restore on the way back in: no countdown can be running on a screen that never scanned, and
     * the countdown owns that view's visibility whenever one is.
     */
    private fun setMainScreenVisible(visible: Boolean) {
        val visibility = if (visible) View.VISIBLE else View.GONE
        val preview = findViewById<View>(R.id.camera_preview)
        statusText?.post { statusText?.visibility = visibility }
        preview?.post { preview.visibility = visibility }
        cameraToggle?.post { cameraToggle?.visibility = visibility }
        controlsScroll?.post { controlsScroll?.visibility = visibility }
        if (!visible) {
            pairingProgress?.post { pairingProgress?.visibility = View.GONE }
        }
    }

    private fun showSetupPanel() {
        say("setup", "ok", "code=first_run reason=no_relay_stored")
        setupPanel?.post { setupPanel?.visibility = View.VISIBLE }
        setMainScreenVisible(false)
    }

    private fun showMainScreen() {
        setupPanel?.post { setupPanel?.visibility = View.GONE }
        setMainScreenVisible(true)
    }

    /** FLAG_DEBUGGABLE rather than a build flag of our own: it is the flag the platform itself sets. */
    private fun isDebugBuild(): Boolean =
        (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0

    private fun randomBytes(count: Int): ByteArray = ByteArray(count).apply { random.nextBytes(this) }

    private fun hexOf(bytes: ByteArray): String = Bytes.toHex(bytes)

    private fun rejectionCode(e: Exception): String =
        if (e is pockpass.crypto.Rejection) e.code else e.javaClass.simpleName

    private fun safe(message: String?): String = message?.replace('\n', ' ')?.take(120) ?: ""

    private fun formatName(format: Int): String = when (format) {
        ImageFormat.JPEG -> "jpeg"
        ImageFormat.YUV_420_888 -> "yuv_420_888"
        else -> "format_$format"
    }

    companion object {
        private const val TAG = "pockpass-a1"
        private const val REQUEST_CAMERA = 1
        private const val EXTRA_TEST_QR = "test_qr_text"
        private const val EXTRA_HOST = "relay_host"
        private const val EXTRA_PORT = "relay_port"
        private const val EXTRA_RELAY_URL = "relay_url"
        private const val ACK_WAIT_MS = 10_000

        /** How often the pairing countdown rewrites its label. A UI cadence, not a protocol deadline. */
        private const val COUNTDOWN_TICK_MS = 1_000L

        /** Run 15: how long a refusal message keeps the status line after a pairing is put back. */
        private const val COUNTDOWN_STATUS_HOLD_MS = 5_000L

        /**
         * Open attempts in one burst. A camera still held by the launch that just died answers
         * ERROR_CAMERA_IN_USE (1) for a moment, and one attempt against that is indistinguishable, from
         * the user's side, from a phone with no working camera.
         */
        private const val MAX_OPEN_ATTEMPTS = 4

        /** Wait before a retry from a camera2 callback, in ms. */
        private const val REOPEN_DELAY_MS = 900L
    }
}
