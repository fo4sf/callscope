// A tiny made-up game, written for the CallScope website. V2 is the "update".
#ifdef NAMES
#define FN extern "C" __declspec(dllexport) __declspec(noinline)
#else
#define FN extern "C" __declspec(noinline)
#endif
struct Player { int health, hunger, armor, weapon, bag_count; int bag[12]; int saves; };
extern "C" { __declspec(dllexport) Player player = {100, 0, 20, 1, 0}; __declspec(dllexport) const char* volatile message_line = ""; }
static unsigned seed = 7;

FN void show_message(const char* text) { message_line = text; }
FN int next_random(int limit) { seed = seed * 1103515245u + 12345u; return (int)((seed >> 16) % (unsigned)limit); }
FN int weapon_power(int weapon) {
#ifdef V2
    if (weapon == 3) return 30 + next_random(10);
#endif
    return weapon == 2 ? 25 : weapon == 1 ? 12 : 5;
}
FN int roll_damage(int weapon) { return weapon_power(weapon) + next_random(6); }
#ifdef V2
static __forceinline
#else
FN
#endif
int armor_reduce(int damage, int armor) { int left = damage - armor / 4; return left < 1 ? 1 : left; }
FN int has_item(int item) { for (int i = 0; i < player.bag_count; i++) if (player.bag[i] == item) return 1; return 0; }
FN int add_item(int item) {
    if (player.bag_count >= 12) { show_message("Your bag is full."); return 0; }
    player.bag[player.bag_count++] = item; return 1;
}
FN void drop_loot() { if (next_random(100) < 40) { add_item(next_random(8)); show_message("You found something."); } }
FN void hurt_player(int damage) {
    player.health -= armor_reduce(damage, player.armor);
    if (player.health <= 0) { player.health = 0; show_message("You died."); }
}
FN int attack_enemy(int* enemy_health) {
    *enemy_health -= roll_damage(player.weapon);
    if (*enemy_health > 0) return 0;
    show_message("Enemy defeated."); drop_loot(); return 1;
}
FN int open_door(int key) {
    if (!has_item(key)) { show_message("This door is locked. You need a key."); return 0; }
    show_message("The door opens."); return 1;
}
FN void update_hunger() { if (++player.hunger > 80) { show_message("You are starving."); hurt_player(player.hunger - 80); } }
FN unsigned save_checksum(const Player* p) { unsigned sum = 17; const int* v = (const int*)p; for (int i = 0; i < 17; i++) sum = sum * 31 + v[i]; return sum; }
FN unsigned save_game(Player* slot) {
    player.saves++;
    volatile int* to = (volatile int*)slot; const int* from = (const int*)&player;
    for (int i = 0; i < 18; i++) to[i] = from[i];
    show_message("Game saved."); return save_checksum(slot);
}
FN int load_game(const Player* slot, unsigned checksum) {
    if (save_checksum(slot) != checksum) { show_message("This save is damaged."); return 0; }
    volatile int* to = (volatile int*)&player; const int* from = (const int*)slot;
    for (int i = 0; i < 18; i++) to[i] = from[i];
    return 1;
}
FN void game_tick(int* enemy_health, int enemy_power, Player* slot) {
    update_hunger();
    if (attack_enemy(enemy_health)) save_game(slot); else hurt_player(enemy_power + next_random(4));
}
