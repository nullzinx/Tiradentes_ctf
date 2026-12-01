#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <sys/ioctl.h>

static void xor_cipher(unsigned char *data, size_t data_len,
                       const unsigned char *key, size_t key_len)
{
    if (data == NULL || key == NULL || key_len == 0)
        return;
    for (size_t i = 0; i < data_len; i++)
        data[i] ^= key[i % key_len];
}

static const char STATE_FILE[] = ".ctf.state";

static size_t random_flag(unsigned char *out, size_t cap)
{
    unsigned char r[16];
    FILE *f = fopen("/dev/urandom", "rb");
    if (f == NULL || fread(r, 1, sizeof(r), f) != sizeof(r)) {
        perror("urandom");
        exit(1);
    }
    fclose(f);

    char hex[33];
    for (int i = 0; i < 16; i++)
        sprintf(hex + i * 2, "%02x", r[i]);

    snprintf((char *)out, cap, "flag{%s}", hex);
    return strlen((char *)out);
}

static void save_state(const unsigned char *enc, size_t len)
{
    FILE *f = fopen(STATE_FILE, "w");
    if (f == NULL) {
        perror("state");
        exit(1);
    }
    for (size_t i = 0; i < len; i++)
        fprintf(f, "%02X", enc[i]);
    fputc('\n', f);
    fclose(f);
}

static size_t load_state(unsigned char *enc, size_t cap)
{
    char buf[256];
    FILE *f = fopen(STATE_FILE, "r");
    if (f == NULL)
        return 0;
    if (fgets(buf, sizeof(buf), f) == NULL) {
        fclose(f);
        return 0;
    }
    fclose(f);

    buf[strcspn(buf, "\r\n")] = '\0';
    size_t hl = strlen(buf);
    if (hl == 0 || hl % 2 != 0 || hl / 2 > cap)
        return 0;

    for (size_t i = 0; i < hl / 2; i++) {
        unsigned int b;
        if (sscanf(buf + i * 2, "%2x", &b) != 1)
            return 0;
        enc[i] = (unsigned char)b;
    }
    return hl / 2;
}

static const unsigned char KEY[] =
    "456aa341739f151cc39c87c5ea627a441ceb9567dc31d3a537e2363c90b6da50";

static const unsigned char PASS_ENC[] = {
    0x5e, 0x42, 0x4f, 0x58, 0x4f, 0x0a, 0x43, 0x59, 0x0a, 0x44, 0x45, 0x0a,
    0x4d, 0x45, 0x4e, 0x0a, 0x48, 0x5f, 0x5e, 0x0a, 0x46, 0x4b, 0x43, 0x44,
    0x0a, 0x43, 0x5d, 0x4b, 0x4d, 0x5f, 0x58, 0x4b, 0x06, 0x4b, 0x44, 0x4e,
    0x0a, 0x5d, 0x43, 0x58, 0x4f, 0x4e, 0x0a, 0x43, 0x59, 0x0a, 0x53, 0x45,
    0x5f, 0x58, 0x0a, 0x5e, 0x58, 0x5f, 0x4f, 0x0a, 0x46, 0x4b, 0x44, 0x4e};

static void login(void)
{
    char password[sizeof(PASS_ENC) + 1];
    for (size_t i = 0; i < sizeof(PASS_ENC); i++)
        password[i] = (char)(PASS_ENC[i] ^ 0x2a);
    password[sizeof(PASS_ENC)] = '\0';

    FILE *file = fopen("ascii.txt", "r");
    if (file == NULL) {
        perror("error in open ascii banner");
        exit(1);
    }
    int c;
    while ((c = fgetc(file)) != EOF)
        putchar(c);
    fclose(file);

    printf("passkey: ");
    fflush(stdout);

    char masterkey[256];
    if (fgets(masterkey, sizeof(masterkey), stdin) == NULL)
        exit(1);
    masterkey[strcspn(masterkey, "\n")] = '\0';

    if (strcmp(masterkey, password) != 0) {
        printf("\033[31macesso negado.\033[0m\n");
        exit(1);
    }
}

#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define DIM     "\033[2m"
#define REV     "\033[7m"
#define C_RED   "\033[1;31m"
#define C_GRN   "\033[1;32m"
#define C_YEL   "\033[1;33m"
#define C_CYN   "\033[1;36m"
#define C_MAG   "\033[1;35m"

static int tui_on = 0;
static int rows = 24, cols = 80;

static void tui_restore(void)
{
    if (!tui_on)
        return;
    tui_on = 0;
    fputs("\033[r\033[?25h" RESET "\033[?1049l", stdout);
    fflush(stdout);
}

static void on_signal(int sig)
{
    (void)sig;
    tui_restore();
    _exit(130);
}

static void get_size(void)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0) {
        rows = ws.ws_row;
        cols = ws.ws_col;
    }
}

static void put_rep(const char *s, int n)
{
    for (int i = 0; i < n; i++)
        fputs(s, stdout);
}

static void tui_init(void)
{
    get_size();
    if (rows < 10) rows = 10;
    if (cols < 40) cols = 40;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    atexit(tui_restore);
    tui_on = 1;

    fputs("\033[?1049h\033[2J\033[?25l", stdout);

    const char *title = " CONSELHO REAL  -  Lisboa, 10/01/1789 ";
    int tl = (int)strlen(title);
    printf("\033[1;1H" REV BOLD "%*s%s%*s" RESET,
           (cols - tl) / 2, "", title, cols - tl - (cols - tl) / 2, "");
    printf("\033[2;1H" DIM);
    put_rep("\xe2\x94\x80", cols);
    fputs(RESET, stdout);

    printf("\033[%d;1H" DIM, rows - 1);
    put_rep("\xe2\x94\x80", cols);
    printf(RESET "\033[%d;1H" REV " [ctrl-c] sair  |  transmissao interceptada %*s" RESET,
           rows, cols - 44 > 0 ? cols - 44 : 0, "");

    printf("\033[3;%dr", rows - 2);
    printf("\033[%d;1H", rows - 2);
    fflush(stdout);
}

static void type_delay(const char *p)
{

    if (((unsigned char)p[1] & 0xC0) != 0x80)
        usleep(16000);
}

static int utf8_width(const char *s, size_t n)
{
    int w = 0;
    for (size_t i = 0; i < n; i++)
        if (((unsigned char)s[i] & 0xC0) != 0x80)
            w++;
    return w;
}

static void new_line(void)
{

    fputs("\n  ", stdout);
}

static void chat_msg(const char *stamp, const char *who, const char *color,
                     const char *text)
{
    int width = cols - 4;
    int col;

    new_line();
    printf(DIM "[%s]" RESET " %s%s" RESET ": ", stamp, color, who);
    col = (int)strlen(stamp) + 2 + 1 + utf8_width(who, strlen(who)) + 2;
    fflush(stdout);

    const char *p = text;
    while (*p) {

        const char *e = p;
        while (*e && *e != ' ')
            e++;
        int ww = utf8_width(p, (size_t)(e - p));

        if (col + ww > width) {
            new_line();
            fputs("    ", stdout);
            col = 4;
        }
        for (const char *q = p; q < e; q++) {
            fputc(*q, stdout);
            fflush(stdout);
            type_delay(q);
        }
        col += ww;
        if (*e == ' ') {
            fputc(' ', stdout);
            col++;
            e++;
        }
        p = e;
    }
    fflush(stdout);
    usleep(1100000);
}

struct line {
    const char *stamp;
    int who;
    const char *text;
};

static void display_chat(void)
{
    static const char *names[]  = {"D. Jos\xc3\xa9 I", "Marqu\xc3\xaas de Pombal", "Nobre portugu\xc3\xaas"};
    static const char *colors[] = {C_RED, C_CYN, C_YEL};

    static const struct line chat[] = {
        {"10/01/1789 - 08:00", 0, "Senhores, recebi not\xc3\xad" "cias de que a arrecada\xc3\xa7\xc3\xa3o de ouro em Minas Gerais est\xc3\xa1 abaixo do esperado. Como justificaremos essa queda \xc3\xa0 Coroa?"},
        {"10/01/1789 - 08:15", 1, "Majestade, devemos manter a meta de arrecada\xc3\xa7\xc3\xa3o de 100 arrobas de ouro por ano."},
        {"10/01/1789 - 08:30", 2, "E se os habitantes das Minas n\xc3\xa3o conseguirem pagar a quantia exigida?"},
        {"10/01/1789 - 08:45", 0, "Nesse caso, a Derrama dever\xc3\xa1 ser aplicada. N\xc3\xa3o permitirei que a Coroa fique sem suas riquezas!"},
        {"10/01/1789 - 09:00", 2, "Majestade, os colonos j\xc3\xa1 est\xc3\xa3o insatisfeitos com tantos impostos. Uma cobran\xc3\xa7" "a for\xc3\xa7" "ada poder\xc3\xa1 provocar revoltas."},
        {"10/01/1789 - 09:20", 1, "A insatisfa\xc3\xa7\xc3\xa3o cresce em Minas Gerais. Alguns habitantes come\xc3\xa7" "am a questionar o dom\xc3\xad" "nio portugu\xc3\xaas."},
        {"10/01/1789 - 09:40", 0, "Portugal n\xc3\xa3o aceitar\xc3\xa1 desobedi\xc3\xaancia! O ouro das Minas deve continuar sustentando os interesses da Coroa."},
        {"10/01/1789 - 10:00", 2, "E se os colonos decidirem lutar contra os impostos e exigir independ\xc3\xaancia?"},
        {"10/01/1789 - 10:15", 0, "Ent\xc3\xa3o dever\xc3\xa3o enfrentar as consequ\xc3\xaancias de desafiar a autoridade portuguesa!"},
        {"10/01/1789 - 10:30", 1, "Que a decis\xc3\xa3o seja registrada. A cobran\xc3\xa7" "a das cem arrobas continuar\xc3\xa1 sendo exigida."},
        {"10/01/1789 - 10:45", 0, "Est\xc3\xa1 encerrada a reuni\xc3\xa3o. A Coroa n\xc3\xa3o abrir\xc3\xa1 m\xc3\xa3o de seus direitos sobre as riquezas de Minas Gerais."},
    };
    const int n = (int)(sizeof(chat) / sizeof(chat[0]));

    int interactive = isatty(STDOUT_FILENO);
    if (interactive)
        tui_init();

    usleep(800000);
    for (int i = 0; i < n; i++) {
        if (interactive) {
            chat_msg(chat[i].stamp, names[chat[i].who], colors[chat[i].who], chat[i].text);
        } else {
            printf("[%s] [%s]: %s\n", chat[i].stamp, names[chat[i].who], chat[i].text);
        }
    }

    if (interactive) {
        new_line();
        new_line();
        printf(C_MAG "-- reuniao encerrada --" RESET);
        fflush(stdout);
        sleep(2);
        tui_restore();
    }
}

static int verify(const char *attempt)
{
    unsigned char enc[64];
    unsigned char try[64];
    size_t len = load_state(enc, sizeof(enc));
    size_t key_len = sizeof(KEY) - 1;
    size_t tl = strlen(attempt);

    if (len == 0) {
        printf(C_YEL "\n  Nenhuma reuniao registrada. Rode ./ctf primeiro.\n\n" RESET);
        return 1;
    }

    if (tl != len) {
        printf(C_RED "\n  Derrama! O ouro nao confere.\n\n" RESET);
        return 1;
    }
    memcpy(try, attempt, tl);
    xor_cipher(try, tl, KEY, key_len);

    if (memcmp(try, enc, len) != 0) {
        printf(C_RED "\n  Derrama! O ouro nao confere.\n\n" RESET);
        return 1;
    }

    printf("\n");
    printf(C_GRN "  +--------------------------------------------------+\n");
    printf("  |                                                  |\n");
    printf("  |   LIBERDADE AINDA QUE TARDIA!                    |\n");
    printf("  |                                                  |\n");
    printf("  |   Voce decifrou a conversa do Conselho Real.     |\n");
    printf("  |   A Inconfidencia Mineira esta vingada.          |\n");
    printf("  |                                                  |\n");
    printf("  +--------------------------------------------------+\n" RESET);
    printf(DIM "\n  flag aceita: %s\n\n" RESET, attempt);
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc >= 2)
        return verify(argv[1]);

    login();

    unsigned char flag[64];
    size_t len = random_flag(flag, sizeof(flag));
    xor_cipher(flag, len, KEY, sizeof(KEY) - 1);
    save_state(flag, len);

    display_chat();

    printf("d.Jos\xc3\xa9: ");
    for (size_t i = 0; i < len; i++)
        printf("%02X", flag[i]);
    printf("\n");
    return 0;
}

