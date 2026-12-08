 package com.shiguang.takeout.common;

import lombok.Data;

import java.io.Serializable;

/**
 * 统一响应结果
 *
 * 约定状态码，全项目通用：
 *   code = 200    成功（正确账号、正常业务流程）
 *   code = 400    参数错误（空用户名、空密码、格式不对等 @Valid 校验失败）
 *   code = 4001   业务失败（错误密码、账号禁用、验证码错……），msg 里放给用户看的原因
 *   code = 401    未登录 / 登录已失效，前端据此跳回登录页
 *
 * 为什么要统一？前端只需要判断 code，不用为每个接口写一套错误处理。
 */
@Data
public class Result<T> implements Serializable {

    private Integer code;
    private String msg;
    private T data;

    public static <T> Result<T> success() {
        Result<T> r = new Result<>();
        r.code = 200;
        r.msg = "操作成功";
        return r;
    }

    public static <T> Result<T> success(T data) {
        Result<T> r = new Result<>();
        r.code = 200;
        r.msg = "操作成功";
        r.data = data;
        return r;
    }

    public static <T> Result<T> success(String msg, T data) {
        Result<T> r = new Result<>();
        r.code = 200;
        r.msg = msg;
        r.data = data;
        return r;
    }
    
    /** 参数错误：空用户名、空密码、格式不正确等，返回 400 */
    public static <T> Result<T> paramError(String msg) {
        Result<T> r = new Result<>();
        r.code = 400;
        r.msg = msg;
        return r;
    }

    /** 业务失败：错误密码、账号禁用、验证码错等，返回 4001 */
    public static <T> Result<T> error(String msg) {
        Result<T> r = new Result<>();
        r.code = 4001;
        r.msg = msg;
        return r;
    }

    public static <T> Result<T> error(Integer code, String msg) {
        Result<T> r = new Result<>();
        r.code = code;
        r.msg = msg;
        return r;
    }
}
