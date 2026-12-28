/*
 * Copyright (c) 2024 Realtek Semiconductor Corp.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <tinyara/mutex.h>
#include "ameba.h"
#include "os_wrapper.h"

/* Static implementation only in FreeRTOS */
int rtos_mutex_create_static(rtos_mutex_t *pp_handle)
{
	return rtos_mutex_create(pp_handle);
}

int rtos_mutex_delete_static(rtos_mutex_t p_handle)
{
	return rtos_mutex_delete(p_handle);
}

int rtos_mutex_recursive_create_static(rtos_mutex_t *pp_handle)
{
	return rtos_mutex_recursive_create(pp_handle);
}

int rtos_mutex_recursive_delete_static(rtos_mutex_t p_handle)
{
	return rtos_mutex_recursive_delete(p_handle);
}

int rtos_mutex_create(rtos_mutex_t *pp_handle)
{
	mutex_t *mutex;

	if (up_interrupt_context()) {
		lldbg("cannot create mutex in interrupt context\n");
		return FAIL;
	}

	if (!pp_handle) {
		dbg("pp_handle is NULL\n");
		return FAIL;
	}

	mutex = (mutex_t *)kmm_zalloc(sizeof(mutex_t));
	if (mutex == NULL) {
		dbg("alloc mutex_t fail\n");
		return FAIL;
	}

#ifdef CONFIG_DEBUG_MM_HEAPINFO
	DEBUG_SET_CALLER_ADDR(mutex);
#endif

	if (nxmutex_init(mutex) != OK) {
		kmm_free(mutex);
		dbg("mutex init fail\n");
		return FAIL;
	}

	*pp_handle = mutex;

	return SUCCESS;
}

int rtos_mutex_delete(rtos_mutex_t p_handle)
{
	if (up_interrupt_context()) {
		lldbg("cannot delete mutex in interrupt context\n");
		return FAIL;
	}

	if (!p_handle) {
		dbg("p_handle is NULL\n");
		return FAIL;
	}

	if (nxmutex_destroy((mutex_t *)p_handle) != OK) {
		dbg("mutex destroy fail\n");
		return FAIL;
	}

	kmm_free((void *)p_handle);

	return SUCCESS;
}

int rtos_mutex_take(rtos_mutex_t p_handle, uint32_t wait_ms)
{
	mutex_t *mutex = (mutex_t *)p_handle;
	int ret;

	if (up_interrupt_context()) {
		lldbg("cannot take mutex in interrupt context\n");
		return FAIL;
	}

	if (!p_handle) {
		dbg("p_handle is NULL\r\n");
		return FAIL;
	}

	if (wait_ms == MUTEX_WAIT_TIMEOUT) {
		ret = nxmutex_lock(mutex);
	} else if (wait_ms == RTOS_TIMEOUT_NONE) {
		ret = nxmutex_trylock(mutex);
	} else {
		ret = nxmutex_timedlock(mutex, wait_ms);
	}

	if (ret != OK) {
		dbg("mutex take 0x%x ms fail ret=%d\n", wait_ms, ret);
		return FAIL;
	}

	return SUCCESS;
}

int rtos_mutex_give(rtos_mutex_t p_handle)
{
	mutex_t *mutex = (mutex_t *)p_handle;
	int ret;

	if (up_interrupt_context()) {
		lldbg("cannot give mutex in interrupt context\n");
		return FAIL;
	}

	if (!p_handle) {
		dbg("pp_handle is NULL\n");
		return FAIL;
	}

	/* The kernel does not catch an unlock by a non-holder when no task is waiting on the mutex */
	if (!nxmutex_is_hold(mutex)) {
		dbg("mutex is not held by the caller\n");
		DEBUGPANIC();
		return FAIL;
	}

	ret = nxmutex_unlock(mutex);
	if (ret != OK) {
		dbg("mutex unlock fail ret=%d\n", ret);
		return FAIL;
	}

	return SUCCESS;
}

int rtos_mutex_recursive_create(rtos_mutex_t *pp_handle)
{
	rmutex_t *rmutex;
	int ret;

	if (up_interrupt_context()) {
		lldbg("cannot create recursive mutex in interrupt context\n");
		return FAIL;
	}

	if (!pp_handle) {
		dbg("pp_handle is NULL\n");
		return FAIL;
	}

	rmutex = (rmutex_t *)kmm_zalloc(sizeof(rmutex_t));
	if (rmutex == NULL) {
		dbg("alloc recursive mutex failed\n");
		return FAIL;
	}

#ifdef CONFIG_DEBUG_MM_HEAPINFO
	DEBUG_SET_CALLER_ADDR(rmutex);
#endif

	ret = nxrmutex_init(rmutex);
	if (ret != OK) {
		dbg("recursive mutex init failed ret=%d\n", ret);
		kmm_free(rmutex);
		return FAIL;
	}

	*pp_handle = rmutex;

	return SUCCESS;
}

int rtos_mutex_recursive_delete(rtos_mutex_t p_handle)
{
	int ret;

	if (up_interrupt_context()) {
		lldbg("cannot delete recursive mutex in interrupt context\n");
		return FAIL;
	}

	if (!p_handle) {
		dbg("p_handle is NULL\n");
		return FAIL;
	}

	ret = nxrmutex_destroy((rmutex_t *)p_handle);
	if (ret != OK) {
		dbg("recursive mutex destroy failed ret=%d\n", ret);
		return FAIL;
	}

	kmm_free(p_handle);

	return SUCCESS;
}

int rtos_mutex_recursive_take(rtos_mutex_t p_handle, uint32_t wait_ms)
{
	rmutex_t *rmutex = (rmutex_t *)p_handle;
	int ret;

	if (up_interrupt_context()) {
		lldbg("cannot take recursive mutex in interrupt context\n");
		return FAIL;
	}

	if (!p_handle) {
		dbg("p_handle is NULL\n");
		return FAIL;
	}

	if (wait_ms == MUTEX_WAIT_TIMEOUT) {
		ret = nxrmutex_lock(rmutex);
	} else if (wait_ms == RTOS_TIMEOUT_NONE) {
		ret = nxrmutex_trylock(rmutex);
	} else {
		ret = nxrmutex_timedlock(rmutex, wait_ms);
	}

	if (ret != OK) {
		dbg("recursive mutex take 0x%x ms fail ret=%d\n", wait_ms, ret);
		return FAIL;
	}

	return SUCCESS;
}

int rtos_mutex_recursive_give(rtos_mutex_t p_handle)
{
	rmutex_t *rmutex = (rmutex_t *)p_handle;
	int ret;

	if (up_interrupt_context()) {
		lldbg("cannot give recursive mutex in interrupt context\n");
		return FAIL;
	}

	if (!p_handle) {
		dbg("p_handle is NULL\n");
		return FAIL;
	}

	/* nxrmutex_unlock() does not check the caller, so a non-holder would lower the owner's lock count */
	if (!nxrmutex_is_hold(rmutex)) {
		dbg("recursive mutex is not held by the caller\n");
		DEBUGPANIC();
		return FAIL;
	}

	ret = nxrmutex_unlock(rmutex);
	if (ret != OK) {
		dbg("recursive mutex unlock failed ret=%d\n", ret);
		return FAIL;
	}

	return SUCCESS;
}
