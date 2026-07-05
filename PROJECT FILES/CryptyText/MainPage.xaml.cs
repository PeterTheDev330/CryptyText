using System.Text;

namespace CryptyText;

public partial class MainPage : ContentPage
{
    private enum PendingOperation { None, Encrypt, Decrypt }

    private PendingOperation _pendingOperation = PendingOperation.None;
    private readonly StringBuilder _pin = new();
    private const int MinPinLength = 4;
    private const int MaxPinLength = 8;

    public MainPage()
    {
        InitializeComponent();
    }

    // TEXT BOX ACTIONS

    private void OnClearInputClicked(object sender, EventArgs e)
    {
        InputEditor.Text = string.Empty;
    }

    private async void OnPasteClicked(object sender, EventArgs e)
    {
        if (Clipboard.HasText)
            InputEditor.Text = await Clipboard.GetTextAsync();
    }

    // RESULT BOX ACTIONS

    private void OnClearResultClicked(object sender, EventArgs e)
    {
        ResultEditor.Text = string.Empty;
    }

    private async void OnCopyClicked(object sender, EventArgs e)
    {
        if (!string.IsNullOrEmpty(ResultEditor.Text))
            await Clipboard.SetTextAsync(ResultEditor.Text);
    }

    // ENCRYPT / DECRYPT TRIGGERS

    private void OnEncryptClicked(object sender, EventArgs e)
    {
        if (string.IsNullOrWhiteSpace(InputEditor.Text))
            return;

        if (CryptoHelper.LooksLikeCryptyTextCipher(InputEditor.Text))
        {
            ShowMessage("Text already encrypted");
            return;
        }

        _pendingOperation = PendingOperation.Encrypt;
        OpenDialPad("Enter PIN to encrypt");
    }

    private void OnDecryptClicked(object sender, EventArgs e)
    {
        if (string.IsNullOrWhiteSpace(InputEditor.Text))
            return;

        if (!CryptoHelper.LooksLikeCryptyTextCipher(InputEditor.Text))
        {
            ShowMessage("Text already decrypted");
            return;
        }

        _pendingOperation = PendingOperation.Decrypt;
        OpenDialPad("Enter PIN to decrypt");
    }

    // DIAL PAD

    private void OpenDialPad(string title)
    {
        _pin.Clear();
        DialPadTitleLabel.Text = title;
        UpdatePinDisplay();
        DialPadOverlay.IsVisible = true;
    }

    private void CloseDialPad()
    {
        _pin.Clear();
        DialPadOverlay.IsVisible = false;
        _pendingOperation = PendingOperation.None;
    }

    private void OnDialKeyClicked(object sender, EventArgs e)
    {
        if (_pin.Length >= MaxPinLength) return;

        if (sender is Button button)
        {
            _pin.Append(button.Text);
            UpdatePinDisplay();
        }
    }

    private void OnDialClearClicked(object sender, EventArgs e)
    {
        _pin.Clear();
        UpdatePinDisplay();
    }

    private async void OnDialConfirmClicked(object sender, EventArgs e)
    {
        if (_pin.Length < MinPinLength)
        {
            await DisplayAlert("PIN too short", $"Enter at least {MinPinLength} digits.", "OK");
            return;
        }

        string pin = _pin.ToString();
        var operation = _pendingOperation;
        CloseDialPad();

        try
        {
            ResultEditor.Text = operation == PendingOperation.Encrypt
                ? CryptoHelper.Encrypt(InputEditor.Text, pin)
                : CryptoHelper.Decrypt(InputEditor.Text, pin);
        }
        catch
        {
            // Wrong PIN and genuinely tampered ciphertext both land here.
            ShowMessage("Text has been tempered with");
        }
    }

    private void UpdatePinDisplay()
    {
        PinDisplayLabel.Text = string.Join(" ", _pin.ToString().Select(_ => "•"));
    }

    // MESSAGE POPUP

    private void ShowMessage(string message)
    {
        MessageLabel.Text = message;
        MessageOverlay.IsVisible = true;
    }

    private void OnMessageOverlayTapped(object sender, EventArgs e)
    {
        MessageOverlay.IsVisible = false;
    }
}