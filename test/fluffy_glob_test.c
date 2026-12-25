/*
 * Fluffy: library-level checks for wildcard (glob) lookups.
 *
 * - X509_load_crl_file() expands a glob, loads every matching PEM CRL file
 *   and tolerates matches that hold no CRL (here: an empty file).
 * - CONF_get1_default_config_file() honours OPENSSL_CONF, and is a list of
 *   every package's file and /etc's without it.
 * - NCONF_load() reads such a list as one file, in which the last value counts,
 *   and names the file that is at fault.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include "testutil.h"

#if !defined(_WIN32) && !defined(OPENSSL_SYS_VMS)
static const char *crl_pattern;
static int crl_expected;
static const char *conf_list, *bad_conf_list;

static int test_crl_file_glob(void)
{
    X509_STORE *st = NULL;
    X509_LOOKUP *lu;
    STACK_OF(X509_OBJECT) *objs = NULL;
    int i, ncrl = 0, ret = 0;

    if (!TEST_ptr(st = X509_STORE_new())
        || !TEST_ptr(lu = X509_STORE_add_lookup(st, X509_LOOKUP_file())))
        goto err;
    if (!TEST_int_eq(X509_load_crl_file(lu, crl_pattern, X509_FILETYPE_PEM),
            crl_expected))
        goto err;
    if (!TEST_ptr(objs = X509_STORE_get1_objects(st)))
        goto err;
    for (i = 0; i < sk_X509_OBJECT_num(objs); i++)
        if (X509_OBJECT_get_type(sk_X509_OBJECT_value(objs, i)) == X509_LU_CRL)
            ncrl++;
    if (!TEST_int_eq(ncrl, crl_expected))
        goto err;
    ret = 1;
err:
    sk_X509_OBJECT_pop_free(objs, X509_OBJECT_free);
    X509_STORE_free(st);
    return ret;
}

static int test_default_config_override(void)
{
    static const char override[] = "/fluffy/override/does-not-exist.cnf";
    char *file = NULL;
    int ret;

    if (!TEST_int_eq(setenv("OPENSSL_CONF", override, 1), 0))
        return 0;
    ret = TEST_ptr(file = CONF_get1_default_config_file())
        && TEST_str_eq(file, override);
    OPENSSL_free(file);
    return ret;
}

static int test_default_config_list(void)
{
    char *file = NULL, expected[256];
    int ret;

    if (!TEST_int_eq(unsetenv("OPENSSL_CONF"), 0))
        return 0;
    BIO_snprintf(expected, sizeof(expected),
        "%s/openssl.cnf:/etc/ssl/openssl.cnf", X509_get_default_cert_area());
    ret = TEST_ptr(file = CONF_get1_default_config_file())
        && TEST_str_eq(file, expected);
    OPENSSL_free(file);
    return ret;
}

static int test_load_config_list(void)
{
    CONF *conf = NULL;
    int ret = TEST_ptr(conf = NCONF_new(NULL))
        && TEST_int_eq(NCONF_load(conf, conf_list, NULL), 1)
        && TEST_str_eq(NCONF_get_string(conf, NULL, "who"), "etc")
        && TEST_str_eq(NCONF_get_string(conf, NULL, "extensions"), "exts")
        && TEST_str_eq(NCONF_get_string(conf, "dn", "O"), "etc")
        && TEST_str_eq(NCONF_get_string(conf, "dn", "CN"), "pkgB");

    NCONF_free(conf);
    return ret;
}

static int test_load_config_list_errors(void)
{
    CONF *conf = NULL;
    const char *data = "";
    int ret = TEST_ptr(conf = NCONF_new(NULL))
        && TEST_int_eq(NCONF_load(conf, "/nonexistent/*/x.cnf", NULL), 0)
        && TEST_int_eq(ERR_GET_REASON(ERR_get_error()), CONF_R_NO_SUCH_FILE)
        && TEST_int_eq(NCONF_load(conf, bad_conf_list, NULL), 0)
        && TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error_data(&data, NULL)),
            CONF_R_MISSING_EQUAL_SIGN)
        && TEST_ptr(strstr(data, "line 2 in "))
        && TEST_ptr(strstr(data, "/sw/pkgB/etc/ssl/bad.cnf"));

    NCONF_free(conf);
    return ret;
}

OPT_TEST_DECLARE_USAGE("crl-glob-pattern expected-crl-count conf-list bad-conf-list\n")

int setup_tests(void)
{
    const char *n;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }
    if (!TEST_ptr(crl_pattern = test_get_argument(0))
        || !TEST_ptr(n = test_get_argument(1))
        || !TEST_ptr(conf_list = test_get_argument(2))
        || !TEST_ptr(bad_conf_list = test_get_argument(3)))
        return 0;
    crl_expected = atoi(n);

    ADD_TEST(test_crl_file_glob);
    ADD_TEST(test_default_config_override);
    ADD_TEST(test_default_config_list);
    ADD_TEST(test_load_config_list);
    ADD_TEST(test_load_config_list_errors);
    return 1;
}

#else

int setup_tests(void)
{
    TEST_note("glob(3) lookups are not available on this platform");
    return 1;
}

#endif
