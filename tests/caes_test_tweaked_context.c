/*
 * Library tweaked_context type test program
 *
 * Copyright (C) 2011-2026, Joachim Metz <joachim.metz@gmail.com>
 *
 * Refer to AUTHORS for acknowledgements.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <common.h>
#include <file_stream.h>
#include <memory.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H )
#include <openssl/evp.h>
#endif

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )
#if !defined( __USE_GNU )
#define __USE_GNU
#define CAES_TEST_DEFINITION_GNU
#endif

#include <dlfcn.h>

#if defined( CAES_TEST_DEFINITION_GNU )
#undef __USE_GNU
#undef CAES_TEST_DEFINITION_GNU
#endif
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#include "caes_test_libcaes.h"
#include "caes_test_libcerror.h"
#include "caes_test_macros.h"
#include "caes_test_memory.h"
#include "caes_test_unused.h"

#include "../libcaes/libcaes_definitions.h"

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS )

#if defined( HAVE_EVP_CIPHERINIT_EX2 )

static int (*caes_test_real_EVP_CIPHER_CTX_reset)(EVP_CIPHER_CTX *)                                                                                              = NULL;
static EVP_CIPHER *(*caes_test_real_EVP_CIPHER_fetch)(OSSL_LIB_CTX *, const char *, const char *)                                                                = NULL;
static int (*caes_test_real_EVP_CipherInit_ex2)(EVP_CIPHER_CTX *, const EVP_CIPHER *, const unsigned char *, const unsigned char *, int, const OSSL_PARAM[])     = NULL;

int caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail                                                                                                          = -1;
int caes_test_EVP_CIPHER_fetch_attempts_before_fail                                                                                                              = -1;
int caes_test_EVP_CipherInit_ex2_attempts_before_fail                                                                                                            = -1;

#else

static int (*caes_test_real_EVP_CIPHER_CTX_set_padding)(EVP_CIPHER_CTX *, int)                                                                    = NULL;
static int (*caes_test_real_EVP_CipherInit_ex)(EVP_CIPHER_CTX *, const EVP_CIPHER *, ENGINE *, const unsigned char *, const unsigned char *, int) = NULL;

int caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail                                                                                     = -1;
int caes_test_EVP_CipherInit_ex_attempts_before_fail                                                                                              = -1;

#endif /* defined( HAVE_EVP_CIPHERINIT_EX2 ) */

static int (*caes_test_real_EVP_CipherUpdate)(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int) = NULL;
int caes_test_EVP_CipherUpdate_attempts_before_fail                                                                 = -1;

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS ) */

#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS )

#if defined( HAVE_EVP_CIPHERINIT_EX2 )

/* Custom EVP_CIPHER_CTX_reset for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_CIPHER_CTX_reset(
     EVP_CIPHER_CTX *c )
{
	int result = 0;

	if( caes_test_real_EVP_CIPHER_CTX_reset == NULL )
	{
		caes_test_real_EVP_CIPHER_CTX_reset = dlsym(
		                                       RTLD_NEXT,
		                                       "EVP_CIPHER_CTX_reset" );

		if( caes_test_real_EVP_CIPHER_CTX_reset == NULL )
		{
			return( 0 );
		}
	}
	if( caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail == 0 )
	{
		caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail = -1;

		return( 0 );
	}
	else if( caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail > 0 )
	{
		caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail--;
	}
	result = caes_test_real_EVP_CIPHER_CTX_reset(
	          c );

	return( result );
}

/* Custom EVP_CIPHER_fetch for testing error cases
 * Returns a pointer to EVP_CIPHER if successful or NULL otherwise
 */
EVP_CIPHER *EVP_CIPHER_fetch(
             OSSL_LIB_CTX *ctx,
             const char *algorithm,
             const char *properties )
{
	EVP_CIPHER *cipher = NULL;

	if( caes_test_real_EVP_CIPHER_fetch == NULL )
	{
		caes_test_real_EVP_CIPHER_fetch = dlsym(
		                                   RTLD_NEXT,
		                                   "EVP_CIPHER_fetch" );

		if( caes_test_real_EVP_CIPHER_fetch == NULL )
		{
			return( NULL );
		}
	}
	if( caes_test_EVP_CIPHER_fetch_attempts_before_fail == 0 )
	{
		caes_test_EVP_CIPHER_fetch_attempts_before_fail = -1;

		return( NULL );
	}
	else if( caes_test_EVP_CIPHER_fetch_attempts_before_fail > 0 )
	{
		caes_test_EVP_CIPHER_fetch_attempts_before_fail--;
	}
	cipher = caes_test_real_EVP_CIPHER_fetch(
	          ctx,
	          algorithm,
	          properties );

	return( cipher );
}

/* Custom EVP_CipherInit_ex2 for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_CipherInit_ex2(
     EVP_CIPHER_CTX *ctx,
     const EVP_CIPHER *cipher,
     const unsigned char *key,
     const unsigned char *iv,
     int enc,
     const OSSL_PARAM params[] )
{
	int result = 0;

	if( caes_test_real_EVP_CipherInit_ex2 == NULL )
	{
		caes_test_real_EVP_CipherInit_ex2 = dlsym(
		                                     RTLD_NEXT,
		                                     "EVP_CipherInit_ex2" );

		if( caes_test_real_EVP_CipherInit_ex2 == NULL )
		{
			return( 0 );
		}
	}
	if( caes_test_EVP_CipherInit_ex2_attempts_before_fail == 0 )
	{
		caes_test_EVP_CipherInit_ex2_attempts_before_fail = -1;

		return( 0 );
	}
	else if( caes_test_EVP_CipherInit_ex2_attempts_before_fail > 0 )
	{
		caes_test_EVP_CipherInit_ex2_attempts_before_fail--;
	}
	result = caes_test_real_EVP_CipherInit_ex2(
	          ctx,
	          cipher,
	          key,
	          iv,
	          enc,
	          params );

	return( result );
}

#else

/* Custom EVP_CIPHER_CTX_set_padding for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_CIPHER_CTX_set_padding(
     EVP_CIPHER_CTX *c,
     int pad )
{
	int result = 0;

	if( caes_test_real_EVP_CIPHER_CTX_set_padding == NULL )
	{
		caes_test_real_EVP_CIPHER_CTX_set_padding = dlsym(
		                                             RTLD_NEXT,
		                                             "EVP_CIPHER_CTX_set_padding" );

		if( caes_test_real_EVP_CIPHER_CTX_set_padding == NULL )
		{
			return( 0 );
		}
	}
	if( caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail == 0 )
	{
		caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail = -1;

		return( 0 );
	}
	else if( caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail > 0 )
	{
		caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail--;
	}
	result = caes_test_real_EVP_CIPHER_CTX_set_padding(
	          c,
	          pad );

	return( result );
}

/* Custom EVP_CipherInit_ex for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_CipherInit_ex(
     EVP_CIPHER_CTX *ctx,
     const EVP_CIPHER *type,
     ENGINE *impl,
     const unsigned char *key,
     const unsigned char *iv,
     int enc )
{
	int result = 0;

	if( caes_test_real_EVP_CipherInit_ex == NULL )
	{
		caes_test_real_EVP_CipherInit_ex = dlsym(
		                                    RTLD_NEXT,
		                                    "EVP_CipherInit_ex" );

		if( caes_test_real_EVP_CipherInit_ex == NULL )
		{
			return( 0 );
		}
	}
	if( caes_test_EVP_CipherInit_ex_attempts_before_fail == 0 )
	{
		caes_test_EVP_CipherInit_ex_attempts_before_fail = -1;

		return( 0 );
	}
	else if( caes_test_EVP_CipherInit_ex_attempts_before_fail > 0 )
	{
		caes_test_EVP_CipherInit_ex_attempts_before_fail--;
	}
	result = caes_test_real_EVP_CipherInit_ex(
	          ctx,
	          type,
	          impl,
	          key,
	          iv,
	          enc );

	return( result );
}

#endif /* defined( HAVE_EVP_CIPHERINIT_EX2 ) */

/* Custom EVP_CipherUpdate for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_CipherUpdate(
     EVP_CIPHER_CTX *ctx,
     unsigned char *out,
     int *outl,
     const unsigned char *in,
     int inl )
{
	int result = 0;

	if( caes_test_real_EVP_CipherUpdate == NULL )
	{
		caes_test_real_EVP_CipherUpdate = dlsym(
		                                   RTLD_NEXT,
		                                   "EVP_CipherUpdate" );

		if( caes_test_real_EVP_CipherUpdate == NULL )
		{
			return( 0 );
		}
	}
	if( caes_test_EVP_CipherUpdate_attempts_before_fail == 0 )
	{
		caes_test_EVP_CipherUpdate_attempts_before_fail = -1;

		return( 0 );
	}
	else if( caes_test_EVP_CipherUpdate_attempts_before_fail > 0 )
	{
		caes_test_EVP_CipherUpdate_attempts_before_fail--;
	}
	result = caes_test_real_EVP_CipherUpdate(
	          ctx,
	          out,
	          outl,
	          in,
	          inl );

	return( result );
}

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS ) */

#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

/* Tests the libcaes_tweaked_context_initialize function
 * Returns 1 if successful or 0 if not
 */
int caes_test_tweaked_context_initialize(
     void )
{
	libcaes_tweaked_context_t *tweaked_context = NULL;
	libcerror_error_t *error                   = NULL;
	int result                                 = 0;

#if defined( HAVE_CAES_TEST_MEMORY )
	int number_of_malloc_fail_tests            = 3;
	int number_of_memset_fail_tests            = 1;
	int test_number                            = 0;
#endif

	/* Test regular cases
	 */
	result = libcaes_tweaked_context_initialize(
	          &tweaked_context,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "tweaked_context",
	 tweaked_context );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcaes_tweaked_context_free(
	          &tweaked_context,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NULL(
	 "tweaked_context",
	 tweaked_context );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libcaes_tweaked_context_initialize(
	          NULL,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	tweaked_context = (libcaes_tweaked_context_t *) 0x12345678UL;

	result = libcaes_tweaked_context_initialize(
	          &tweaked_context,
	          &error );

	tweaked_context = NULL;

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_CAES_TEST_MEMORY )

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_AES_H )
	/* No additional test definitions needed
	 */

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && !defined( HAVE_EVP_CIPHER_CTX_INIT ) && defined( HAVE_EVP_CRYPTO_AES_XTS )
	number_of_malloc_fail_tests = 2;

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && !defined( HAVE_EVP_CIPHER_CTX_INIT ) && ( defined( HAVE_EVP_CRYPTO_AES_CBC ) || defined( HAVE_EVP_CRYPTO_AES_ECB ) )
	number_of_malloc_fail_tests = 5;

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_AES_H ) */

	/* 1 fail in memory_allocate_structure
	 * 2 fail in memory_allocate_structure of libcaes_context_initialize of main context or in EVP_CIPHER_CTX_new
	 * 3 fail in memory_allocate_structure of libcaes_context_initialize of tweak context or in EVP_CIPHER_CTX_new of libcaes_context_initialize
	 * 4 fail in memory_allocate_structure of libcaes_context_initialize of tweak context
	 * 5 fail in EVP_CIPHER_CTX_new of libcaes_context_initialize of tweak context
	 */
	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libcaes_tweaked_context_initialize with malloc failing
		 */
		caes_test_malloc_attempts_before_fail = test_number;

		result = libcaes_tweaked_context_initialize(
		          &tweaked_context,
		          &error );

		if( caes_test_malloc_attempts_before_fail != -1 )
		{
			caes_test_malloc_attempts_before_fail = -1;

			if( tweaked_context != NULL )
			{
				libcaes_tweaked_context_free(
				 &tweaked_context,
				 NULL );
			}
		}
		else
		{
			CAES_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			CAES_TEST_ASSERT_IS_NULL(
			 "tweaked_context",
			 tweaked_context );

			CAES_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libcaes_tweaked_context_initialize with memset failing
		 */
		caes_test_memset_attempts_before_fail = test_number;

		result = libcaes_tweaked_context_initialize(
		          &tweaked_context,
		          &error );

		if( caes_test_memset_attempts_before_fail != -1 )
		{
			caes_test_memset_attempts_before_fail = -1;

			if( tweaked_context != NULL )
			{
				libcaes_tweaked_context_free(
				 &tweaked_context,
				 NULL );
			}
		}
		else
		{
			CAES_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			CAES_TEST_ASSERT_IS_NULL(
			 "tweaked_context",
			 tweaked_context );

			CAES_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_CAES_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( tweaked_context != NULL )
	{
		libcaes_tweaked_context_free(
		 &tweaked_context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libcaes_tweaked_context_free function
 * Returns 1 if successful or 0 if not
 */
int caes_test_tweaked_context_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libcaes_tweaked_context_free(
	          NULL,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libcaes_tweaked_context_set_keys function
 * Returns 1 if successful or 0 if not
 */
int caes_test_tweaked_context_set_keys(
     void )
{
	uint8_t key[ 16 ];
	uint8_t tweak_key[ 16 ];

	libcaes_tweaked_context_t *tweaked_context = NULL;
	libcerror_error_t *error                   = NULL;
	int result                                 = 0;

	/* Initialize test
	 */
	result = libcaes_tweaked_context_initialize(
	          &tweaked_context,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "tweaked_context",
	 tweaked_context );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libcaes_tweaked_context_set_keys(
	          NULL,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          -1,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          NULL,
	          128,
	          tweak_key,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          0,
	          tweak_key,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          NULL,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          0,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_AES_H )
	/* No additional test definitions needed
	 */

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS )

#if defined( HAVE_CAES_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED )

	/* Test libcaes_tweaked_context_set_keys with memcpy of key failing
	 */
	caes_test_memcpy_attempts_before_fail = 0;

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	if( caes_test_memcpy_attempts_before_fail != -1 )
	{
		caes_test_memcpy_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	/* Test libcaes_tweaked_context_set_keys with memcpy of tweak_key failing
	 */
	caes_test_memcpy_attempts_before_fail = 1;

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	if( caes_test_memcpy_attempts_before_fail != -1 )
	{
		caes_test_memcpy_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_CAES_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED ) */

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && ( defined( HAVE_EVP_CRYPTO_AES_CBC ) || defined( HAVE_EVP_CRYPTO_AES_ECB ) )

#if defined( HAVE_CAES_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED )

	/* Test libcaes_tweaked_context_set_keys with memcpy failing in libcaes_context_set_key of main context
	 */
	caes_test_memcpy_attempts_before_fail = 0;

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	if( caes_test_memcpy_attempts_before_fail != -1 )
	{
		caes_test_memcpy_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	/* Test libcaes_tweaked_context_set_keys with memcpy failing in libcaes_context_set_key of tweak context
	 */
	caes_test_memcpy_attempts_before_fail = 1;

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	if( caes_test_memcpy_attempts_before_fail != -1 )
	{
		caes_test_memcpy_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_CAES_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED ) */

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_AES_H ) */

	/* Clean up
	 */
	result = libcaes_tweaked_context_free(
	          &tweaked_context,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NULL(
	 "tweaked_context",
	 tweaked_context );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( tweaked_context != NULL )
	{
		libcaes_tweaked_context_free(
		 &tweaked_context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libcaes_crypt_xts function
 * Returns 1 if successful or 0 if not
 */
int caes_test_crypt_xts(
     void )
{
	uint8_t key[ 16 ]         = {
		0x8a, 0xfb, 0x90, 0xc2, 0xec, 0x92, 0x4c, 0x4b, 0x0b, 0x0b, 0xd8, 0x40, 0xfb, 0x1e, 0xfc, 0x84 };
	uint8_t tweak_key[ 16 ]   = {
		0x2c, 0x93, 0x85, 0xa1, 0x4d, 0x1c, 0xa9, 0x5b, 0xd4, 0xd1, 0x2c, 0xbf, 0x9a, 0xb5, 0x88, 0xed };
	uint8_t tweak_value[ 16 ] = {
		0xb2, 0xf8, 0xc6, 0x37, 0x4e, 0xb2, 0x75, 0xc1, 0x74, 0x4e, 0x85, 0xaa, 0x21, 0xf8, 0xea, 0x6b };

	uint8_t input_data[ 25 ] = {
		0xf4, 0xbb, 0xaa, 0x8e, 0xbd, 0x48, 0x0d, 0x2a, 0x2a, 0x37, 0x1b, 0xea, 0xb3, 0xd8, 0xb3, 0x87,
		0xc0, 0x22, 0x82, 0x67, 0x8c, 0x60, 0x00, 0x22, 0x7b };

	uint8_t expected_output_data[ 25 ] = {
		0xd9, 0xd8, 0xf0, 0x06, 0x83, 0xbc, 0xd4, 0x89, 0x15, 0x48, 0x82, 0x29, 0x0f, 0x24, 0x62, 0x47,
		0x26, 0xe0, 0x93, 0x39, 0x07, 0x83, 0xd4, 0x95, 0x9a };
	uint8_t output_data[ 25 ];

	libcaes_tweaked_context_t *tweaked_context = NULL;
	libcerror_error_t *error                   = NULL;
	size_t maximum_size                        = 0;
	int result                                 = 0;

#if defined( HAVE_CAES_TEST_MEMORY ) && !( defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS ) )
	int test_number                            = 0;
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS )
	maximum_size = (size_t) INT_MAX;
#else
	maximum_size = (size_t) SSIZE_MAX;
#endif

	/* Initialize test
	 */
	result = libcaes_tweaked_context_initialize(
	          &tweaked_context,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "tweaked_context",
	 tweaked_context );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcaes_tweaked_context_set_keys(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          key,
	          128,
	          tweak_key,
	          128,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = memory_compare(
	          output_data,
	          expected_output_data,
	          25 );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test error cases
	 */
	result = libcaes_crypt_xts(
	          NULL,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          -1,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          NULL,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          0,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          NULL,
	          25,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	if( maximum_size > 0 )
	{
		result = libcaes_crypt_xts(
		          tweaked_context,
		          LIBCAES_CRYPT_MODE_DECRYPT,
		          tweak_value,
		          16,
		          input_data,
		          maximum_size + 1,
		          output_data,
		          25,
		          &error );

		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          0,
	          output_data,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          NULL,
	          25,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          (size_t) SSIZE_MAX + 1,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          0,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	CAES_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS )

#if defined( HAVE_CAES_TEST_MEMORY )

	/* Test libcaes_crypt_xts with memset of block_data failing
	 */
	caes_test_memset_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_memset_attempts_before_fail != -1 )
	{
		caes_test_memset_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_CAES_TEST_MEMORY ) */

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

#if defined( HAVE_EVP_CIPHERINIT_EX2 )

	/* Test libcaes_crypt_xts with EVP_CIPHER_CTX_reset failing
	 */
	caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail != -1 )
	{
		caes_test_EVP_CIPHER_CTX_reset_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	/* Test libcaes_crypt_xts with EVP_CIPHER_fetch failing
	 */
	caes_test_EVP_CIPHER_fetch_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_EVP_CIPHER_fetch_attempts_before_fail != -1 )
	{
		caes_test_EVP_CIPHER_fetch_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	/* Test libcaes_crypt_xts with EVP_CipherInit_ex2 failing
	 */
	caes_test_EVP_CipherInit_ex2_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_EVP_CipherInit_ex2_attempts_before_fail != -1 )
	{
		caes_test_EVP_CipherInit_ex2_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#else

	/* Test libcaes_crypt_xts with EVP_CipherInit_ex failing
	 */
	caes_test_EVP_CipherInit_ex_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_EVP_CipherInit_ex_attempts_before_fail != -1 )
	{
		caes_test_EVP_CipherInit_ex_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	/* Test libcaes_crypt_xts with EVP_CIPHER_CTX_set_padding failing
	 */
	caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail != -1 )
	{
		caes_test_EVP_CIPHER_CTX_set_padding_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_EVP_CIPHERINIT_EX2 ) */

	/* Test libcaes_crypt_xts with EVP_CipherUpdate failing
	 */
	caes_test_EVP_CipherUpdate_attempts_before_fail = 0;

	result = libcaes_crypt_xts(
	          tweaked_context,
	          LIBCAES_CRYPT_MODE_DECRYPT,
	          tweak_value,
	          16,
	          input_data,
	          25,
	          output_data,
	          25,
	          &error );

	if( caes_test_EVP_CipherUpdate_attempts_before_fail != -1 )
	{
		caes_test_EVP_CipherUpdate_attempts_before_fail = -1;
	}
	else
	{
		CAES_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		CAES_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#else

#if defined( HAVE_CAES_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED )

	/* 1 memcpy of input_data to output_data
	 * 2 memcpy of encrypted_tweak_value to encrypted_tweak_value_copy
	 * 3 memcpy of encrypted_tweak_value_copy to encrypted_tweak_value
	 * 4 memcpy of remaining output data
	 * 5 memcpy of input data to block data
	 */
	for( test_number = 0;
	     test_number < 5;
	     test_number++ )
	{
		/* Test libcaes_crypt_xts with memcpy failing
		 */
		caes_test_memcpy_attempts_before_fail = test_number;

		result = libcaes_crypt_xts(
		          tweaked_context,
		          LIBCAES_CRYPT_MODE_DECRYPT,
		          tweak_value,
		          16,
		          input_data,
		          25,
		          output_data,
		          25,
		          &error );

		if( caes_test_memcpy_attempts_before_fail != -1 )
		{
			caes_test_memcpy_attempts_before_fail = -1;
		}
		else
		{
			CAES_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			CAES_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_CAES_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED ) */

#if defined( HAVE_CAES_TEST_MEMORY ) && !defined( LIBCAES_HAVE_AES_SUPPORT )

	/* Test libcaes_crypt_xts with memset failing
	 */
	for( test_number = 0;
	     test_number < 9;
	     test_number++ )
	{
		caes_test_memset_attempts_before_fail = test_number;

		result = libcaes_crypt_xts(
		          tweaked_context,
		          LIBCAES_CRYPT_MODE_DECRYPT,
		          tweak_value,
		          16,
		          input_data,
		          25,
		          output_data,
		          25,
		          &error );

		if( caes_test_memset_attempts_before_fail != -1 )
		{
			caes_test_memset_attempts_before_fail = -1;
		}
		else
		{
			CAES_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			CAES_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_CAES_TEST_MEMORY ) && !defined( LIBCAES_HAVE_AES_SUPPORT ) */

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_CRYPTO_AES_XTS ) */

	/* Clean up
	 */
	result = libcaes_tweaked_context_free(
	          &tweaked_context,
	          &error );

	CAES_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	CAES_TEST_ASSERT_IS_NULL(
	 "tweaked_context",
	 tweaked_context );

	CAES_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( tweaked_context != NULL )
	{
		libcaes_tweaked_context_free(
		 &tweaked_context,
		 NULL );
	}
	return( 0 );
}

/* The main program
 */
#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
int wmain(
     int argc CAES_TEST_ATTRIBUTE_UNUSED,
     wchar_t * const argv[] CAES_TEST_ATTRIBUTE_UNUSED )
#else
int main(
     int argc CAES_TEST_ATTRIBUTE_UNUSED,
     char * const argv[] CAES_TEST_ATTRIBUTE_UNUSED )
#endif
{
	CAES_TEST_UNREFERENCED_PARAMETER( argc )
	CAES_TEST_UNREFERENCED_PARAMETER( argv )

	CAES_TEST_RUN(
	 "libcaes_tweaked_context_initialize",
	 caes_test_tweaked_context_initialize );

	CAES_TEST_RUN(
	 "libcaes_tweaked_context_free",
	 caes_test_tweaked_context_free );

	CAES_TEST_RUN(
	 "libcaes_tweaked_context_set_keys",
	 caes_test_tweaked_context_set_keys );

	CAES_TEST_RUN(
	 "libcaes_crypt_xts",
	 caes_test_crypt_xts );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}

