#pragma once
#ifndef INTERRUPTIBLE_SLEEP_H
#define INTERRUPTIBLE_SLEEP_H

#include <thread>
#include <chrono>
#include <mutex>
#include <condition_variable>
#include <atomic>

namespace interruptible_sleep
{
	// Class for waiting with a timeout (with the possibility of interruption from another thread)
	class InterruptibleSleep
	{
	public:
		// Method for waiting with timeout
		// Returns: true - if the wait was interrupted; false - if the timeout expired
		template<class _Rep, class _Period>
		bool Sleep(std::chrono::duration<_Rep, _Period> timeout)
		{
			std::unique_lock<std::mutex> lock(m_mtx);

			// wait_for will return std::cv_status::no_timeout if it was interrupted and std::cv_status::timeout if the timer expired
			auto status = m_cv.wait_for(lock, timeout);

			if (status == std::cv_status::no_timeout && m_interrupted.load())
			{
				// reset flag for next use
				m_interrupted.store(false);
				return true;
			}

			// timeout expired
			return false;
		}

		// Method to interrupt a waiting thread from another thread
		void Interrupt()
		{
			m_interrupted.store(true);
			m_cv.notify_all(); // awaken the waiting stream
		}

	private:
		std::mutex m_mtx;
		std::condition_variable m_cv;
		std::atomic<bool> m_interrupted{ false };
	};
}

#endif // !INTERRUPTIBLE_SLEEP_H
