/*
 * Copyright (c) 2024 Realtek Semiconductor Corp.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include "ameba.h"
#include "os_wrapper.h"
#include <fcntl.h>
#include <tinyara/fs/fs.h>
#include <tinyara/mqueue.h>

int rtos_queue_create(rtos_queue_t *pp_handle, uint32_t msg_num, uint32_t msg_size)
{
	struct file *queue;
	/* The following character array of size 9 is used to store pointer address in hex represented as ascii.
	   As address has 32-bit integer value, the maximum string length in hex is 8 with 1 null character.*/
	char mq_name[9];
	struct mq_attr attr;
	int ret;

	if (!pp_handle) {
		dbg("pp_handle is NULL\n");
		return FAIL;
	}

	if (*pp_handle) {
		dbg("msg queue already init\n");
		return FAIL;
	}

	attr.mq_maxmsg = msg_num;
	attr.mq_msgsize = msg_size > CONFIG_MQ_MAXMSGSIZE? CONFIG_MQ_MAXMSGSIZE : msg_size;

	itoa((int) pp_handle, mq_name, 16);

	queue = (struct file *)kmm_zalloc(sizeof(struct file));
	if (queue == NULL) {
		dbg("alloc msg queue fail\n");
		return FAIL;
	}

	ret = file_mq_open(queue, (const char *) mq_name, O_RDWR | O_CREAT, 0666, &attr);
	if (ret < 0) {
		dbg("mq open fail: %d\n", ret);
		kmm_free(queue);
		return FAIL;
	}

	/* The queue is only reached through the handle, so remove the name now to let close free it */
	ret = file_mq_unlink(mq_name);
	if (ret < 0) {
		dbg("mq unlink fail: %d\n", ret);
	}

	*pp_handle = queue;

	return SUCCESS;
}

int rtos_queue_delete(rtos_queue_t p_handle)
{
	(void)p_handle;
	/* TIZEN_RT_NOT_REQUIRED */
	dbg("%s not implemented\n", __FUNCTION__);
	return FAIL;
	/* Below implementation is based on osif */
	// int ret;

	// if (!p_handle) {
	// 	dbg("p_handle is NULL\n");
	// 	return FAIL;
	// }

	// if (mq_close((mqd_t) p_handle) != OK) {
	// 	ret = get_errno();
	// 	dbg("mq 0x%x close fail: %d\n", p_handle, ret);
	// 	return FAIL;
	// }

	// return SUCCESS;
}

uint32_t rtos_queue_message_waiting(rtos_queue_t p_handle)
{
	(void)p_handle;
	/* TIZEN_RT_NOT_REQUIRED */
	dbg("%s not implemented\n", __FUNCTION__);
	return FAIL;
	/* Below implementation is based on osif */
	// if (!p_handle) {
	// 	dbg("p_handle is NULL\n");
	// 	return FAIL;
	// }

	// if (p_msg_num == NULL) {
	// 	dbg("p_msg_num is NULL\n");
	// 	return FAIL;
	// }

	// *p_msg_num = ((mqd_t) p_handle)->msgq->nmsgs;
}

int rtos_queue_send(rtos_queue_t p_handle, void *p_msg, uint32_t wait_ms)
{
	/* Below implementation is based on osif */
	struct file *queue = (struct file *)p_handle;
	struct mq_attr attr;
	int prio = MQ_PRIO_MAX - 1;
	int ret;

	if (!p_handle) {
		dbg("p_handle is NULL\n");
		return FAIL;
	}

	ret = file_mq_getattr(queue, &attr);
	if (ret < 0) {
		dbg("mq getattr fail: %d\n", ret);
		return FAIL;
	}

	if (wait_ms != RTOS_MAX_TIMEOUT && rtos_critical_is_in_interrupt() == false) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += wait_ms / 1000;
		ts.tv_nsec += (wait_ms % 1000) * 1000 * 1000;
		if (ts.tv_nsec >= NSEC_PER_SEC) {
			ts.tv_sec ++;
			ts.tv_nsec -= NSEC_PER_SEC;
		}
		ret = file_mq_timedsend(queue, p_msg, attr.mq_msgsize, prio, &ts);
		if (ret < 0) {
			dbg("mq time send fail: %d\n", ret);
			return FAIL;
		}
	} else {
		ret = file_mq_send(queue, p_msg, attr.mq_msgsize, prio);
		if (ret < 0) {
			dbg("mq send fail: %d\n", ret);
			return FAIL;
		}
	}

	return SUCCESS;
}

int rtos_queue_send_to_front(rtos_queue_t p_handle, void *p_msg, uint32_t wait_ms)
{
	(void)p_handle;
	(void)p_msg;
	(void)wait_ms;
	/* TIZEN_RT_NOT_REQUIRED */
	dbg("%s not implemented\n", __FUNCTION__);
	return FAIL;
}

int rtos_queue_receive(rtos_queue_t p_handle, void *p_msg, uint32_t wait_ms)
{
	struct file *queue = (struct file *)p_handle;
	struct mq_attr attr;
	unsigned int prio;
	int ret;

	if (!p_handle) {
		dbg("p_handle is NULL\n");
		return FAIL;
	}

	ret = file_mq_getattr(queue, &attr);
	if (ret < 0) {
		dbg("mq getattr fail: %d\n", ret);
		return FAIL;
	}

	if (rtos_critical_is_in_interrupt() == true) {
		DEBUGASSERT(wait_ms == RTOS_TIMEOUT_NONE);

		ret = file_mq_receive(queue, p_msg, attr.mq_msgsize, &prio);
		return ret < 0 ? FAIL : SUCCESS;
	}

	if (wait_ms != RTOS_MAX_TIMEOUT) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += wait_ms / 1000;
		ts.tv_nsec += (wait_ms % 1000) * 1000 * 1000;
		if (ts.tv_nsec >= NSEC_PER_SEC) {
			ts.tv_sec ++;
			ts.tv_nsec -= NSEC_PER_SEC;
		}
		ret = file_mq_timedreceive(queue, p_msg, attr.mq_msgsize, &prio, &ts);
		if (ret < 0) {
			if (-ETIMEDOUT != ret) {
				dbg("mq time receive fail errno: %d\n", ret);
			}
			return FAIL;
		}
	} else {
		ret = file_mq_receive(queue, p_msg, attr.mq_msgsize, &prio);
		if (ret < 0) {
			dbg("mq receive fail: %d\n", ret);
			return FAIL;
		}
	}

	return SUCCESS;
}

int rtos_queue_peek(rtos_queue_t p_handle, void *p_msg, uint32_t wait_ms)
{
	(void)p_handle;
	(void)p_msg;
	(void)wait_ms;
	/* TIZEN_RT_NOT_REQUIRED */
	dbg("%s not implemented\n", __FUNCTION__);
	return FAIL;
}
