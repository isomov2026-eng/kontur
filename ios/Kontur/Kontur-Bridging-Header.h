#ifndef KONTUR_BRIDGE_H
#define KONTUR_BRIDGE_H

char *kontur_sign(const char *ipa, const char *identity, const char *profiles_json,
                  const char *password, const char *output);
void kontur_free_error(char *error);

#endif
